"""Exercise the release binary over MCP and verify the resulting URL at an isolated S3 server.

Needs AWS CLI, a running S3-compatible server, AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY for a disposable account, and --endpoint. Creates and
removes a uniquely named test bucket. The script prints only acceptance results.
"""

import argparse
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def accept(args, directory):
    bucket = "signet-" + secrets.token_hex(8)
    directory = Path(directory)
    pw = directory / "password"
    pw.write_text(secrets.token_urlsafe(40))
    pw.chmod(0o600)
    binary = str(Path(args.binary).resolve())

    def cli(who, *command, stdin=""):
        return subprocess.check_output(
            [
                binary,
                "--dir",
                str(directory / who),
                "--passphrase-file",
                str(pw),
                *command,
            ],
            input=stdin,
            text=True,
        ).strip()

    def aws(*command):
        subprocess.run(
            [
                "aws",
                "--region",
                "us-east-1",
                "--endpoint-url",
                args.endpoint,
                "s3api",
                *command,
            ],
            stdout=subprocess.DEVNULL,
            check=True,
            env={**os.environ, "AWS_PAGER": ""},
        )

    wallet = cli("wallet", "init", "--address", "https://wallet.example.com/test")
    agent = cli(
        "signer", "init", "--address", "https://agent.example.com/test", "--p256"
    )
    mirror = directory / "histories"
    mirror.mkdir()
    shutil.copy(
        directory / "signer" / "did.jsonl",
        mirror / (hashlib.sha256(agent.encode()).hexdigest() + ".jsonl"),
    )
    port, owner_port = free_port(), free_port()
    server = subprocess.Popen(
        [
            binary,
            "--dir",
            str(directory / "wallet"),
            "--passphrase-file",
            str(pw),
            "serve",
            "--history-dir",
            str(mirror),
            "--listen",
            f"127.0.0.1:{port}",
            "--owner",
            f"127.0.0.1:{owner_port}",
        ]
    )
    owner = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
    )
    url = f"http://127.0.0.1:{owner_port}"

    def post(action, fields):
        with owner.open(
            url + "/" + action, urllib.parse.urlencode(fields).encode(), timeout=10
        ) as res:
            return res.read().decode()

    counter = 0
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    def rpc(method, params, proof=None, notice=False):
        nonlocal counter
        counter += 1
        obj = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notice:
            obj["id"] = counter
        h = dict(headers)
        if proof:
            h["Signet-Intent"] = proof
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp", json.dumps(obj).encode(), h
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            if sid := r.headers.get("mcp-session-id"):
                headers["mcp-session-id"] = sid
            data = r.read().decode()
        if notice:
            return None
        if data.startswith("event:") or "data:" in data:
            data = next(
                l[5:].strip()
                for l in data.splitlines()
                if l.startswith("data:") and '"jsonrpc"' in l
            )
        return json.loads(data)["result"]

    container_name = None
    created = False
    uploaded = False
    try:
        for _ in range(200):
            if server.poll() is not None:
                raise RuntimeError("wallet exited")
            try:
                owner.open(url, timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        html = post(
            "login", {"value": (directory / "wallet" / "owner.token").read_text()}
        )
        csrf = re.search(r'name="csrf" value="([^"]+)"', html)[1]
        n = post("challenge", {"csrf": csrf, "value": agent})
        proof = cli("signer", "enroll-proof", "--wallet", wallet, "--challenge", n)
        post("enroll", {"csrf": csrf, "value": proof})
        creds = {
            "type": "s3",
            "region": "us-east-1",
            "endpoint": args.endpoint,
            "access_key": os.environ["AWS_ACCESS_KEY_ID"],
            "secret_key": os.environ["AWS_SECRET_ACCESS_KEY"],
        }
        post("credential", {"csrf": csrf, "id": "storage", "value": json.dumps(creds)})
        target = {"bucket": bucket, "key": "allowed.txt"}
        op = "s3.object.get.v1"
        grant = post(
            "grant",
            {
                "csrf": csrf,
                "value": json.dumps(
                    {
                        "agent": agent,
                        "credential": "storage",
                        "op": op,
                        "target": target,
                        "expires": int(time.time()) + 600,
                        "limit": 5,
                        "step_up": False,
                    }
                ),
            },
        )
        aws("create-bucket", "--bucket", bucket)
        created = True
        payload = directory / "data"
        payload.write_text("Signet read-back")
        aws(
            "put-object",
            "--bucket",
            bucket,
            "--key",
            target["key"],
            "--body",
            str(payload),
        )
        uploaded = True
        init = rpc(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "standalone-acceptance", "version": "1"},
            },
        )
        headers["mcp-protocol-version"] = init["protocolVersion"]
        rpc("notifications/initialized", {}, notice=True)
        assert op in [t["name"] for t in rpc("tools/list", {})["tools"]]
        call = {"name": op, "arguments": target}

        def sign():
            return cli(
                "signer",
                "sign",
                "--wallet",
                wallet,
                "--grant",
                grant,
                "--op",
                op,
                stdin=json.dumps(target),
            )

        token = sign()
        response = rpc("tools/call", call, token)
        assert not response.get("isError"), "wallet rejected approved call"
        capability = json.loads(response["content"][0]["text"])
        with urllib.request.urlopen(capability["url"], timeout=10) as r:
            assert r.read() == payload.read_bytes()
        try:
            urllib.request.urlopen(
                capability["url"].replace("allowed.txt", "another.txt"), timeout=4
            )
        except urllib.error.HTTPError as e:
            assert e.code == 403
        else:
            raise AssertionError("S3 accepted a changed key")
        assert rpc("tools/call", call, token)["isError"]
        post("revoke", {"csrf": csrf, "id": grant})
        assert rpc("tools/call", call, sign())["isError"]
        active = post(
            "grant",
            {
                "csrf": csrf,
                "value": json.dumps(
                    {
                        "agent": agent,
                        "credential": "storage",
                        "op": op,
                        "target": target,
                        "expires": int(time.time()) + 1800,
                        "limit": 5,
                        "step_up": False,
                    }
                ),
            },
        )

        def active_proof():
            return cli(
                "signer",
                "sign",
                "--wallet",
                wallet,
                "--grant",
                active,
                "--op",
                op,
                stdin=json.dumps(target),
            )

        used = active_proof()
        assert not rpc("tools/call", call, used).get("isError")
        server.terminate()
        server.wait(timeout=10)
        backup = directory / "backup.age"
        cli("wallet", "export", str(backup))
        cli("recovery", "restore", str(backup))
        with sqlite3.connect(directory / "recovery" / "policy.sqlite") as db:
            assert db.execute(
                "SELECT count(*) FROM grants WHERE revoked=0"
            ).fetchone() == (0,)
        bundle = directory / "move.age"
        cli("wallet", "export", str(bundle), "--handoff")
        refused = subprocess.run(
            [
                binary,
                "--dir",
                str(directory / "wallet"),
                "--passphrase-file",
                str(pw),
                "serve",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert refused.returncode and "handed off" in refused.stderr
        cli("destination", "restore", str(bundle), "--resume-handoff")
        if args.image:
            name = "signet-transfer-" + secrets.token_hex(4)
            container_name = name
            server = subprocess.Popen(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    name,
                    "--user",
                    f"{os.getuid()}:{os.getgid()}",
                    "-v",
                    f"{directory}:/test",
                    "-p",
                    f"127.0.0.1:{port}:8090",
                    args.image,
                    "--dir",
                    "/test/destination",
                    "--passphrase-file",
                    "/test/password",
                    "serve",
                    "--history-dir",
                    "/test/histories",
                    "--listen",
                    "0.0.0.0:8090",
                ]
            )
        else:
            server = subprocess.Popen(
                [
                    binary,
                    "--dir",
                    str(directory / "destination"),
                    "--passphrase-file",
                    str(pw),
                    "serve",
                    "--history-dir",
                    str(mirror),
                    "--listen",
                    f"127.0.0.1:{port}",
                    "--owner",
                    f"127.0.0.1:{owner_port}",
                ]
            )
        headers.pop("mcp-session-id", None)
        for _ in range(150):
            if server.poll() is not None:
                raise RuntimeError("destination exited")
            try:
                rpc(
                    "initialize",
                    {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "restored", "version": "1"},
                    },
                )
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("destination unavailable")
        rpc("notifications/initialized", {}, notice=True)
        assert rpc("tools/call", call, used)["isError"]
        assert rpc("tools/call", call, sign())["isError"]
        reply = rpc("tools/call", call, active_proof())
        assert not reply.get("isError"), "active transferred grant rejected"
        with urllib.request.urlopen(
            json.loads(reply["content"][0]["text"])["url"], timeout=10
        ) as response:
            assert response.read() == payload.read_bytes()
        print(
            "PASS: signed MCP, S3 read-back, target confinement, replay, revocation, inactive backup recovery, fenced source and active grant after handoff"
        )
    finally:
        if container_name:
            subprocess.run(
                ["docker", "stop", "-t", "1", container_name],
                stdout=subprocess.DEVNULL,
                check=False,
            )
        server.terminate()
        server.wait(timeout=10)
        if uploaded:
            aws("delete-object", "--bucket", bucket, "--key", "allowed.txt")
        if created:
            aws("delete-bucket", "--bucket", bucket)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--binary", default="target/debug/signet-core")
    parser.add_argument(
        "--image", help="Run the restored destination in this local Linux OCI image"
    )
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        accept(arguments, directory)
