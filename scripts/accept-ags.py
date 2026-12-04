# /// script
# requires-python = ">=3.13"
# dependencies = ["aiohttp==3.14.5", "grpcio-tools==1.85.3"]
# ///
"""Exercise AGS, Agentgateway and Signet using disposable local keys and storage.

Run with uv and pass an AGS source checkout containing the wallet interop fixture.
Docker Desktop must support host.docker.internal and the two test images.
"""

import argparse
import asyncio
import base64
import contextlib
import hashlib
import json
import os
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

import aiohttp
import grpc

gwimg = "cr.agentgateway.dev/agentgateway@sha256:771afaf093065477fa296eb90dcb618a0300165f12a32f80bbdd1427fab900ec"
minio = "minio/minio@sha256:14cea493d9a34af32f524e538b8346cf79f3321eff8e708c1e2960462bd8936e"


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def read(url, timeout=3):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read(1048577)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def signer_reply(child):
    if not select.select([child.stdout], [], [], 20)[0]:
        raise RuntimeError("timed out awaiting the isolated signer")
    reply = child.stdout.readline().strip()
    require(reply, "isolated signer exited before replying")
    return reply


def gateway_config(binding, op, grpcport, mcp):
    gwgrant = {
        "binding": binding,
        "target": "storage",
        "revision": "1",
        "all_tools": False,
        "allowed_tools": [op],
    }
    metadata = {
        "attempt": "mcpGuardrails.attempt",
        "scope": json.dumps(json.dumps(binding)),
        "runtime_agent": '"fixture"',
        "binding_grant": json.dumps(json.dumps(gwgrant)),
        "intent_profiles": json.dumps(
            json.dumps(
                [
                    {
                        "agentId": binding["agent_id"],
                        "tool": op,
                        "profile": "storage",
                    }
                ]
            )
        ),
    }
    return {
        "mcp": {
            "port": 3000,
            "policies": {
                "mcpGuardrails": {
                    "processors": [
                        {
                            "kind": "remote",
                            "host": f"host.docker.internal:{grpcport}",
                            "methods": {"tools/call": "full"},
                            "failureMode": "failClosed",
                            "metadata": metadata,
                            "requestHeaders": {"allowed": ["mcp-protocol-version"]},
                        }
                    ]
                }
            },
            "targets": [
                {
                    "name": "storage",
                    "mcp": {"host": f"http://host.docker.internal:{mcp}/mcp"},
                }
            ],
        }
    }


async def start_storage(root, service, ready, storage_image, s3, bucket, key, expected):
    region = "us-east-1"
    s3url = f"http://127.0.0.1:{s3}"
    ak = secrets.token_hex(10)
    sk = secrets.token_urlsafe(36)
    envfile = root / "minio.env"
    envfile.write_text("MINIO_ROOT_USER=" + ak + "\nMINIO_ROOT_PASSWORD=" + sk + "\n")
    envfile.chmod(0o600)
    storage = service(
        storage_image,
        "storage",
        f"127.0.0.1:{s3}:9000",
        ["--env-file", str(envfile)],
        ["server", "/data"],
    )
    await ready(s3url + "/minio/health/live", storage)
    awsenv = {
        **os.environ,
        "AWS_ACCESS_KEY_ID": ak,
        "AWS_SECRET_ACCESS_KEY": sk,
        "AWS_SESSION_TOKEN": "",
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
    }
    (root / "object").write_bytes(expected)
    for cmd in (
        ["create-bucket", "--bucket", bucket],
        [
            "put-object",
            "--bucket",
            bucket,
            "--key",
            key,
            "--body",
            str(root / "object"),
        ],
    ):
        subprocess.run(
            ["aws", "--region", region, "--endpoint-url", s3url, "s3api", *cmd],
            env=awsenv,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    return {
        "type": "s3",
        "region": region,
        "endpoint": s3url,
        "access_key": ak,
        "secret_key": sk,
    }


def write_vector(output_path, root, first, did, wallet, op, args):
    payload = json.loads(base64.urlsafe_b64decode(first.split(".")[1] + "=="))
    public = {
        "issuer": did,
        "history": (root / "agent.jsonl").read_text(),
        "token": first,
        "time": payload["iat"],
        "audience": wallet,
        "op": op,
        "args": args,
        "reject": [
            {"time": payload["exp"]},
            {"audience": "did:webvh:fixture:other.example"},
            {"args": {**args, "key": "other.txt"}},
            {"op": "github.issue.comment.v1"},
        ],
    }
    with output_path.open("x") as output:
        json.dump(public, output, indent=2)
        output.write("\n")


async def run(root, options):
    from grpc_tools import protoc

    ags = options.ags_checkout.resolve()
    outbound = ags / "deploy/outbound"
    import grpc_tools

    proto_include = Path(grpc_tools.__file__).parent / "_proto"
    if protoc.main(
        [
            "protoc",
            "-I" + str(outbound),
            "-I" + str(proto_include),
            "--python_out=" + str(root),
            "--grpc_python_out=" + str(root),
            str(outbound / "ext_mcp.proto"),
        ]
    ):
        raise RuntimeError("could not build AGS protocol bindings")
    sys.path[:0] = [str(root), str(outbound)]
    import ext_mcp_pb2_grpc
    from guardrail import Guardrail

    walletbin = options.wallet_binary.resolve()
    agsbin = (options.ags_bin_dir or ags / "target/debug").resolve()
    stack = contextlib.ExitStack()

    def spawn(cmd, env=None, pipes=False):
        f = stack.enter_context(open(root / ("log-" + secrets.token_hex(4)), "w"))
        child = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.PIPE if pipes else subprocess.DEVNULL,
            stdout=subprocess.PIPE if pipes else f,
            stderr=f,
            text=True,
        )

        def stop():
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()

        stack.callback(stop)
        return child

    def save(name, contents):
        f = root / name
        f.write_text(json.dumps(contents))
        return str(f)

    def service(image, name, ports, extra, cmd):
        full = f"signet-cross-{name}-{secrets.token_hex(4)}"
        stack.callback(
            lambda: subprocess.run(
                ["docker", "rm", "-f", full],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        return spawn(
            ["docker", "run", "--rm", "--name", full, "-p", ports, *extra, image, *cmd]
        )

    async def ready(url, process):
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(
                    f"{Path(process.args[0]).name} terminated during startup"
                )
            try:
                await asyncio.to_thread(read, url, 0.4)
                return
            except OSError:
                await asyncio.sleep(0.1)
        raise RuntimeError("local service startup timed out")

    try:
        gwport, mcp, owner, enf, s3 = ports(5)
        rawkey = secrets.token_hex(32)
        peer = secrets.token_urlsafe(46)
        control = secrets.token_urlsafe(46)
        binding = {
            "organization_id": "fixture-org",
            "tenant_id": "fixture-tenant",
            "agent_id": str(uuid.uuid4()),
        }
        save("scope.json", binding)
        passfile = root / "pass"
        passfile.write_text(secrets.token_urlsafe(36))
        passfile.chmod(0o600)
        mirror = root / "mirror"
        mirror.mkdir()
        (root / "custody").mkdir(mode=0o700)
        common = [
            str(walletbin),
            "--dir",
            str(root / "wallet"),
            "--passphrase-file",
            str(passfile),
        ]
        wallet = subprocess.check_output(
            [*common, "init", "--address", "https://wallet.example/ags-interop"],
            text=True,
        ).strip()
        (root / "audience").write_text(wallet)
        walletproc = spawn(
            [
                *common,
                "serve",
                "--listen",
                f"127.0.0.1:{mcp}",
                "--owner",
                f"127.0.0.1:{owner}",
                "--allowed-host",
                "localhost,127.0.0.1,host.docker.internal",
                "--history-dir",
                str(mirror),
            ]
        )
        owner_headers = {"Content-Type": "application/json"}

        def owner_api(method, path, payload=None):
            data = json.dumps(payload).encode() if payload is not None else None
            req = urllib.request.Request(
                f"http://127.0.0.1:{owner}/api/v1/{path.lstrip('/')}",
                data,
                owner_headers,
                method=method,
            )
            with urllib.request.urlopen(req, timeout=5) as res:
                return json.loads(res.read().decode())

        for _ in range(100):
            if walletproc.poll() is not None:
                raise RuntimeError("wallet terminated during startup")
            token_file = root / "wallet/owner.token"
            if token_file.exists():
                owner_headers["Authorization"] = (
                    "Bearer " + token_file.read_text().strip()
                )
                try:
                    await asyncio.to_thread(owner_api, "GET", "wallet")
                    break
                except OSError:
                    pass
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError("wallet owner API startup timed out")

        signer = spawn(
            [str(agsbin / "examples/wallet_interop_fixture")],
            {
                **os.environ,
                "AGS_INTEROP_FIXTURE_DIR": str(root),
                "AGS_INTENT_ADMISSION_KEY": rawkey,
            },
            True,
        )
        did = signer_reply(signer)
        require(did.startswith("did:webvh:"), "managed DID creation failed")
        shutil.copyfile(
            root / "agent.jsonl",
            mirror / (hashlib.sha256(did.encode()).hexdigest() + ".jsonl"),
        )
        nonce = owner_api("POST", "agents/challenges", {"did": did})["challenge"]
        signer.stdin.write(nonce + "\n")
        signer.stdin.flush()
        owner_api("POST", "agents/enroll", {"proof": signer_reply(signer)})
        bucket = "interop-fixture"
        key = "approved.txt"
        op = "s3.object.get.v1"
        args = {"bucket": bucket, "key": key}
        expected = b"Signet local AGS interop"
        s3url = f"http://127.0.0.1:{s3}"
        credential = await start_storage(
            root, service, ready, options.storage_image, s3, bucket, key, expected
        )
        owner_api("POST", "accounts", {"handle": "s3", "credential": credential})
        grant = owner_api(
            "POST",
            "grants",
            {
                "agent": did,
                "credential": "s3",
                "op": op,
                "target": args,
                "expires": int(time.time()) + 600,
                "limit": 5,
                "step_up": False,
            },
        )["grant_id"]
        signer.stdin.write(grant + "\n")
        signer.stdin.flush()
        signer_port = int(signer_reply(signer))
        ef = f"http://127.0.0.1:{enf}"
        target = ef + "/fixture"
        env = {
            **os.environ,
            "AGS_CONTROL_TOKEN": control,
            "AGS_EVIDENCE_TOKEN": secrets.token_urlsafe(45),
            "AGS_EVIDENCE_URL": "http://127.0.0.1:9/internal/v1/evidence",
            "AGS_SIGNAL_JOURNAL_PATH": str(root / "journal.db"),
            "AGS_INSTANCE_ID": "fixture",
            "AGS_ASSIGNED_AGENT_IDS": binding["agent_id"],
            "AGS_ALLOW_LOOPBACK_TARGET": "true",
            "AGS_DESTINATION_POLICY_FILE": save(
                "dest.json", {"allow_loopback": True, "upstream_urls": [target]}
            ),
            "AGS_A2A_ISSUER": "https://fixture.test",
            "AGS_A2A_AUDIENCE": "fixture",
            "AGS_JWKS_JSON_FILE": save(
                "jwks.json",
                {"keys": [{"kty": "RSA", "kid": "fixture", "e": "AQAB", "n": "qQ"}]},
            ),
            "AGS_LISTEN_ADDR": f"127.0.0.1:{enf}",
            "AGS_GATEWAY_EXECUTOR_TOKEN": peer,
            "AGS_INTENT_ADMISSION_KEY": rawkey,
        }
        enforcement = spawn([str(agsbin / "ags-enforcement")], env)
        await ready(ef + "/healthz", enforcement)
        async with aiohttp.ClientSession() as http:
            now = time.time_ns() // 1_000_000
            config = dict(
                schema_version=1,
                binding=binding,
                policy=dict(
                    block_new_invocations=False,
                    allowed_callers=None,
                    allowed_operations=None,
                ),
                generation=1,
                revision=1,
                issued_at_unix_ms=now,
                expires_at_unix_ms=now + 120000,
                private_target=target,
            )
            sha = hashlib.sha256(
                json.dumps(config, separators=(",", ":")).encode()
            ).hexdigest()
            async with http.post(
                ef + "/internal/v1/snapshots/" + binding["agent_id"],
                json={"content": config, "digest_sha256": sha},
                headers={"Authorization": "Bearer " + control},
            ) as r:
                require(r.status == 200, "fixture policy activation failed")
            os.environ["AGS_INTENT_SIGNER_URL"] = (
                f"http://127.0.0.1:{signer_port}/internal/v1/identity/admitted-intents"
            )
            grpcserver = grpc.aio.server()
            processor = Guardrail(http, ef, [], peer)
            captured = []
            original = processor.CheckRequest

            async def observe(request, context):
                result = await original(request, context)
                for header in result.header_mutation.set:
                    if header.key == "signet-intent":
                        captured.append(header.value.decode("ascii"))
                return result

            processor.CheckRequest = observe
            ext_mcp_pb2_grpc.add_ExtMcpServicer_to_server(processor, grpcserver)
            grpcport = grpcserver.add_insecure_port("127.0.0.1:0")
            await grpcserver.start()
            try:
                gatewayfile = save(
                    "gateway.json", gateway_config(binding, op, grpcport, mcp)
                )
                # Expose only this synthetic route on loopback.
                gateway = service(
                    gwimg,
                    "gateway",
                    f"127.0.0.1:{gwport}:3000",
                    ["-v", gatewayfile + ":/gateway.json:ro"],
                    ["-f", "/gateway.json"],
                )
                headers = {"Accept": "application/json, text/event-stream"}
                url = f"http://127.0.0.1:{gwport}/mcp"

                async def rpc(method, params, h=headers, to=None, notice=False):
                    obj = {"jsonrpc": "2.0", "method": method, "params": params}
                    if not notice:
                        obj["id"] = str(uuid.uuid4())
                    async with http.post(
                        to or url,
                        json=obj,
                        headers=h,
                        timeout=aiohttp.ClientTimeout(total=12),
                    ) as r:
                        require(
                            200 <= r.status < 300,
                            "HTTP " + str(r.status) + " on " + method,
                        )
                        if "mcp-session-id" in r.headers:
                            h["mcp-session-id"] = r.headers["mcp-session-id"]
                        data = await r.text()
                        if not data:
                            return {}
                        if "text/event-stream" in r.headers.get("content-type", ""):
                            data = next(
                                line[5:]
                                for line in data.splitlines()
                                if line.startswith("data:")
                                and line[5:].strip().startswith("{")
                            )
                        return json.loads(data)

                init = {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "local-interoperability", "version": "1"},
                }
                for _ in range(55):
                    if gateway.poll() is not None:
                        raise RuntimeError("Agentgateway failed to start")
                    try:
                        res = await rpc("initialize", init)
                        headers["mcp-protocol-version"] = res["result"][
                            "protocolVersion"
                        ]
                        break
                    except (OSError, aiohttp.ClientError, KeyError):
                        await asyncio.sleep(0.2)
                else:
                    raise RuntimeError("Agentgateway initialization timed out")
                await rpc("notifications/initialized", {}, notice=True)
                listed = await rpc("tools/list", {})
                tools = listed["result"]["tools"]
                available = [t["name"] for t in tools if t["name"].endswith(op)]
                require(len(available) == 1, "native wallet tool discovery failed")

                async def call(params):
                    result = await rpc(
                        "tools/call", {"name": available[0], "arguments": params}
                    )
                    return result.get(
                        "result",
                        {
                            "isError": True,
                            "reason": result.get("error", {}).get("code"),
                        },
                    )

                result = await call(args)
                require(
                    not result.get("isError") and len(captured) == 1,
                    "gateway did not dispatch an accepted signed call",
                )
                cap = json.loads(result["content"][0]["text"])
                require(
                    cap["url"].startswith(s3url + "/" + bucket + "/" + key + "?"),
                    "incorrect capability target",
                )
                require(read(cap["url"]) == expected, "object mismatch")
                print(
                    "Successful real AGS admission, managed signature, gateway delivery, wallet issuance and storage read-back",
                    flush=True,
                )
                first = captured[0]
                direct = {"Accept": "application/json, text/event-stream"}
                wallet_url = f"http://127.0.0.1:{mcp}/mcp"
                await rpc("initialize", init, direct, wallet_url)
                await rpc("notifications/initialized", {}, direct, wallet_url, True)
                direct["Signet-Intent"] = first
                replay = await rpc(
                    "tools/call", {"name": op, "arguments": args}, direct, wallet_url
                )
                require(replay["result"].get("isError"), "wallet accepted replay")
                require(
                    (await call({**args, "key": "other.txt"})).get("isError"),
                    "wrong resource accepted",
                )
                require(
                    len(captured) == 2, "resource denial did not reach the signed path"
                )
                owner_api("POST", f"grants/{grant}/revoke", {})
                require((await call(args)).get("isError"), "revoked grant accepted")
                require(
                    len(captured) == 3, "revocation check did not reach the signed path"
                )
                signer.terminate()
                signer.wait(timeout=5)
                require((await call(args)).get("isError"), "signer outage admitted")
                require(len(captured) == 3, "unexpected proof during signer outage")
                with sqlite3.connect(root / "wallet/policy.sqlite") as db:
                    require(
                        db.execute(
                            "select count(*) from attempts where state='capability_issued'"
                        ).fetchone()
                        == (1,),
                        "expected exactly one issuance",
                    )
                with sqlite3.connect(root / "journal.db") as db:
                    require(
                        db.execute(
                            "select count(*) from action_attempts where allowed=1"
                        ).fetchone()[0]
                        >= 3,
                        "admission journal incomplete",
                    )
                print(
                    "Passed replay, wrong target, revoked grant and signer outage; wallet recorded one issuance",
                    flush=True,
                )
                if options.public_vector:
                    write_vector(
                        options.public_vector, root, first, did, wallet, op, args
                    )
            finally:
                await grpcserver.stop(0)
    finally:
        stack.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ags-checkout", type=Path, required=True)
    parser.add_argument("--ags-bin-dir", type=Path, help="AGS debug build directory")
    parser.add_argument(
        "--wallet-binary",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "target/debug/signet-core",
    )
    parser.add_argument(
        "--storage-image", default=minio, help="Local or pullable MinIO test image"
    )
    parser.add_argument(
        "--public-vector",
        type=Path,
        help="New file for the public synthetic signature fixture",
    )
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="signet-interop-") as directory:
        asyncio.run(run(Path(directory), options))
