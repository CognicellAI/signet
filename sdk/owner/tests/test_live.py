"""Acceptance checks against a disposable signet wallet.

Run with SIGNET_BIN pointing at a local binary. The browser test uses installed Chrome.
"""

import asyncio
import hashlib
import json
import os
import secrets
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
import time
from pathlib import Path

import httpx
import pytest

from signet_owner import OwnerClient, OwnerError

ROOT = Path(__file__).resolve().parents[3]
OPERATION = "s3.presign.get.v1"
TARGET = {"bucket": "fixture-bucket", "key": "report.csv"}
CREDENTIAL = {
    "type": "s3", "region": "us-east-1", "endpoint": "https://s3.example.test",
    "access_key": "fixture-access", "secret_key": "fixture-secret",
}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(predicate, process, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Fixture process exited with status {process.returncode}")
        try:
            if predicate():
                return
        except (OSError, httpx.TransportError):
            pass
        time.sleep(.1)
    raise TimeoutError("Fixture did not become ready")


class WalletFixture:
    def __init__(self, directory, binary):
        self.wallet_dir = directory / "wallet"
        self.agent_dir = directory / "agent"
        self.binary = binary
        self.secret_file = directory / "passphrase"
        self.secret_file.write_text(secrets.token_urlsafe(32))
        self.secret_file.chmod(0o600)
        self.history = directory / "history"
        self.history.mkdir()
        self.public_port = free_port()
        self.owner_port = free_port()
        self.public_url = f"http://127.0.0.1:{self.public_port}"
        self.owner_url = f"http://127.0.0.1:{self.owner_port}"
        self.did = self.command(
            self.wallet_dir, "init", "--address", "https://wallet.example.test",
            "--service-url", self.public_url + "/a2a",
        )
        self.agent_did = self.command(self.agent_dir, "init", "--address", "https://agent.example.test")
        name = hashlib.sha256(self.agent_did.encode()).hexdigest() + ".jsonl"
        (self.history / name).write_bytes((self.agent_dir / "did.jsonl").read_bytes())
        self.process = None

    def args(self, directory, *args):
        return [self.binary, "--dir", str(directory), "--passphrase-file", str(self.secret_file), *args]

    def command(self, directory, *args, data=None):
        return subprocess.run(self.args(directory, *args), input=data, stdout=subprocess.PIPE,
                              check=True, timeout=30).stdout.decode().strip()

    def start(self):
        self.process = subprocess.Popen(self.args(
            self.wallet_dir, "serve", "--listen", f"127.0.0.1:{self.public_port}",
            "--owner", f"127.0.0.1:{self.owner_port}", "--public-url", self.public_url,
            "--history-dir", str(self.history),
        ), stdin=subprocess.DEVNULL)

        def ready():
            token = (self.wallet_dir / "owner.token").read_text().strip()
            return httpx.get(
                self.owner_url + "/api/v1/wallet", headers={"Authorization": f"Bearer {token}"},
                timeout=1, trust_env=False,
            ).is_success

        wait_for(ready, self.process)

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None

    def owner(self):
        return OwnerClient(wallet_dir=self.wallet_dir, base_url=self.owner_url)

    def proof(self, body):
        return self.command(self.agent_dir, "sign-request", "--wallet", self.did, data=body)

    def envelope(self):
        body = json.dumps({
            "wallet_did": self.did, "app_origin": "https://requester.example.test",
            "account_label": "Review demo", "account_id_hash": hashlib.sha256(b"fixture").hexdigest(),
            "challenge": secrets.token_urlsafe(32), "callback_url": "https://requester.example.test/connect/callback",
        }).encode()
        return {"proof_jws": self.proof(body), "payload_json": body.decode()}

    def invoke(self, *, grant_id=None, calls=3, key=TARGET["key"], operation=OPERATION, args=None):
        nonce = secrets.token_urlsafe(16)
        payload = {"wallet_did": self.did, "request_id": nonce, "action": "invoke", "op": operation, "args": args or TARGET | {"key": key}}
        if grant_id is not None:
            payload["grant_id"] = grant_id
        else:
            payload["jit_grant"] = {"reason": "Read fixture report", "requested_limit": calls, "requested_ttl_secs": 600}
        body = json.dumps({
            "id": nonce, "jsonrpc": "2.0", "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "messageId": nonce, "parts": [{"data": payload}]}},
        }).encode()
        return httpx.post(self.public_url + "/a2a", content=body, trust_env=False, headers={
            "Authorization": f"Bearer {self.proof(body)}",
            "A2A-Version": "1.0", "Content-Type": "application/a2a+json",
        }, timeout=10)


@pytest.fixture
def wallet(tmp_path):
    binary = os.environ.get("SIGNET_BIN")
    if not binary:
        pytest.skip("Set SIGNET_BIN to run the live owner checks")
    instance = WalletFixture(tmp_path, str(Path(binary).resolve()))
    try:
        instance.start()
        yield instance
    finally:
        instance.stop()


def test_live_sdk_routes_and_restart(wallet):
    directory = ROOT / "packs" / "linear"
    index = json.loads((directory / "pack.json").read_text())
    manifest_set = {row["file"]: json.loads((directory / row["file"]).read_text()) for row in index["operations"]}

    async def run():
        async with wallet.owner() as owner:
            assert (await owner.wallet())["wallet_did"] == wallet.did
            updated = await owner.update_settings({"wallet_labels": {"tier": "test"}})
            assert updated["authorization"]["wallet_labels"] == {"tier": "test"}
            assert await owner.packs() == []
            receipt = await owner.install_pack({"bundle": {"index": index, "manifests": manifest_set}, "allow_unsigned": True})
            assert (await owner.packs())[0]["pack_sha256"] == receipt["pack_sha256"]
            assert await owner.policies() == []
            code = 'forbid(principal,action,resource) when { context.phase == "fixture" };'
            await owner.put_policy({"policy_id": "fixture", "source": code, "enabled": False})
            assert (await owner.policies())[0]["policy_id"] == "fixture"
            await owner.delete_policy("fixture")
            await owner.add_account("fixture", CREDENTIAL)
            assert (await owner.accounts())[0]["handle"] == "fixture"
            with pytest.raises(OwnerError):
                await owner.start_oauth({
                    "handle": "bad", "provider": "fixture", "issuer": "http://127.0.0.1",
                    "resource": "http://127.0.0.1", "client_id": "client", "client_auth_method": "none",
                })
            envelope = wallet.envelope()
            assert (await owner.inspect_connect(envelope))["agent_did"] == wallet.agent_did
            assert (await owner.connect(envelope))["agent"]["connected"]
            assert (await owner.agents())[0]["did"] == wallet.agent_did
            assert await owner.put_listings(wallet.agent_did, [OPERATION]) == [OPERATION]
            assert await owner.listings(wallet.agent_did) == [OPERATION]
            grant = await owner.create_grant({
                "agent_did": wallet.agent_did, "credential_handle": "fixture", "op": OPERATION,
                "target": TARGET, "limit_calls": 2, "expires_at": int(time.time()) + 300,
            })
            assert (await owner.grants())[0]["id"] == grant["id"]
            binding = {"policy_id": "cap", "policy_revision": "1"}
            await owner.put_policy({**binding, "enabled": False, "source":
                '@max_artifact_ttl("19") permit(principal,action == Action::"s3.presign.get.v1",resource);'})
            rebound = await owner.rebind_grants([{
                "grant_id": grant["id"], "grant_revision": grant["version"], "attachments": [binding],
            }])
            assert rebound[0]["attachments"] == [binding]
            assert rebound[0]["permit_digest"] != grant["permit_digest"]
            await owner.revoke(grant["id"])
            history = await owner.grant_revisions(grant["id"])
            assert [g["version"] for g in history] == [1, 2, 3]
            assert history[-1]["revoked"] and history[1]["attachments"] == [binding]
            stream = owner.events()
            assert (await anext(stream))["kind"] == "reconcile"
            await asyncio.to_thread(wallet.stop)
            await asyncio.to_thread(wallet.start)
            assert (await anext(stream))["kind"] == "reconcile"
            task = wallet.invoke().json()["result"]["task"]
            event = await asyncio.wait_for(anext(stream), 5)
            assert event["task_id"] == task["id"]
            records = await owner.tasks(state="TASK_STATE_AUTH_REQUIRED")
            assert records[0]["id"] == task["id"]
            assert "decision" not in task
            assert records[0]["decision"]["verdict"] == "step_up"
            await owner.deny(task["id"])
            await stream.aclose()
            assert await owner.recent_events()
            assert "# TYPE" in await owner.metrics()
            await owner.disconnect_agent(wallet.agent_did)
            assert not (await owner.agents())[0]["connected"]
            await owner.delete_account("fixture")
            assert await owner.accounts() == []

    asyncio.run(asyncio.wait_for(run(), 90))


def test_playwright_pair_list_approve_revoke(wallet):
    playwright = pytest.importorskip("playwright.sync_api")
    port = free_port()
    base = f"http://127.0.0.1:{port}"

    async def seal():
        async with wallet.owner() as owner:
            await owner.add_account("fixture", CREDENTIAL)

    asyncio.run(seal())
    companion = subprocess.Popen([
        sys.executable, "-m", "signet_owner.web", "--dir", str(wallet.wallet_dir),
        "--owner-url", wallet.owner_url, "--port", str(port), "--no-open",
    ], stdout=subprocess.PIPE, text=True)
    try:
        assert companion.stdout.readline().startswith("Signet Owner Companion")
        login = companion.stdout.readline().strip()
        wait_for(lambda: httpx.get(base + "/login", timeout=1, trust_env=False).is_success, companion)
        with playwright.sync_playwright() as driver:
            browser = driver.chromium.launch(channel="chrome")
            page = browser.new_page()
            outbound = []
            page.on("request", lambda request: outbound.append(request.url))
            page.goto(login)
            playwright.expect(page.get_by_role("heading", name="Wallet", exact=True)).to_be_visible()
            page.get_by_role("link", name="Connect", exact=True).click()
            page.get_by_label("Signed Connect envelope").fill(json.dumps(wallet.envelope()))
            page.get_by_role("button", name="Inspect request").click()
            playwright.expect(page.get_by_text(wallet.agent_did, exact=True)).to_be_visible()
            page.get_by_role("button", name="Confirm pairing").click()
            playwright.expect(page.get_by_label("Connect proof")).to_be_visible()
            page.get_by_role("link", name="Agents").click()
            page.get_by_role("link", name="Edit discovery listings").click()
            page.get_by_role("checkbox", name=OPERATION).check()
            page.get_by_role("button", name="Save listings").click()
            playwright.expect(page.get_by_role("checkbox", name=OPERATION)).to_be_checked()
            page.get_by_role("link", name="Approvals").click()
            playwright.expect(page.get_by_text("Listening for wallet activity.")).to_be_visible()
            task = wallet.invoke().json()["result"]["task"]
            assert task["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"
            playwright.expect(page.get_by_text("https://requester.example.test")).to_be_visible()
            playwright.expect(page.get_by_text("report.csv", exact=True)).to_be_visible()
            page.get_by_text("Narrow request").click()
            decision = page.locator("details").filter(has_text="Narrow request")
            decision.get_by_label("Provider credential").select_option("fixture")
            decision.get_by_label("Call limit").fill("2")
            decision.get_by_role("button", name="Approve narrower limits").click()
            playwright.expect(page.get_by_text("TASK_STATE_COMPLETED", exact=False)).to_be_visible()
            page.get_by_role("link", name="Grants").click()
            article = page.get_by_role("article")
            grant_id = article.locator("code").inner_text()
            article.locator("summary").filter(has_text="Revoke grant").click()
            article.get_by_label(f"Type {grant_id} to confirm").fill(grant_id)
            article.get_by_role("button", name="Revoke grant").click()
            playwright.expect(page.get_by_text("Revoked", exact=True)).to_be_visible()
            page.get_by_role("link", name="Wallet", exact=True).click()
            playwright.expect(page.get_by_text("Listening for wallet activity.")).to_be_visible()
            denial = page.get_by_role("listitem").filter(has_text="a2a.policy_denied grant_revoked")
            playwright.expect(denial).to_have_count(0)
            assert wallet.invoke(grant_id=grant_id).status_code == 403
            playwright.expect(denial).to_be_visible(timeout=15_000)
            assert all(not url.startswith(wallet.owner_url) for url in outbound)
            browser.close()
    finally:
        companion.terminate()
        companion.wait(timeout=10)


def test_terminal_approve_narrow_deny_and_revoke(wallet):
    pexpect = pytest.importorskip("pexpect")

    async def setup():
        async with wallet.owner() as owner:
            await owner.add_account("fixture", CREDENTIAL)
            await owner.connect(wallet.envelope())

    asyncio.run(setup())
    commands = ["--dir", str(wallet.wallet_dir), "--owner-url", wallet.owner_url]
    cli = Path(sys.executable).with_name("signet-approve")
    with pexpect.spawn(str(cli), ["watch", *commands], encoding="utf-8", timeout=30) as terminal:
        terminal.expect("Watching Signet")
        first = wallet.invoke().json()["result"]["task"]["id"]
        terminal.expect_exact(first)
        terminal.expect("skip >")
        terminal.sendline("a")
        terminal.expect("Credential handle >")
        terminal.sendline("missing-account")
        terminal.expect("skip >")
        terminal.sendline("a")
        terminal.expect("Credential handle >")
        terminal.sendline("fixture")
        terminal.expect("Approved")

        # A unique active grant is selected before scope, even for a JIT
        # invocation. A target mismatch must never open another grant.
        assert wallet.invoke(key="second.csv").status_code == 403

        async def retire_first():
            async with wallet.owner() as owner:
                await owner.revoke((await owner.grants())[0]["id"])

        asyncio.run(retire_first())
        second = wallet.invoke(key="second.csv").json()["result"]["task"]["id"]
        terminal.expect_exact(second)
        terminal.expect("skip >")
        terminal.sendline("n")
        terminal.expect("Credential handle >")
        terminal.sendline("fixture")
        terminal.expect("Call limit")
        terminal.sendline("2")
        terminal.expect("Budget maximum")
        terminal.sendline("")
        terminal.expect("Duration in seconds")
        terminal.sendline("")
        terminal.expect("Approved")

        third = wallet.invoke(key="second.csv").json()["result"]["task"]["id"]
        terminal.expect_exact(third)
        terminal.expect("skip >")
        terminal.sendline("d")
        terminal.expect("Denied")

    async def verify():
        async with wallet.owner() as owner:
            tasks = {row["id"]: row for row in await owner.tasks()}
            assert tasks[first]["state"] == tasks[second]["state"] == "TASK_STATE_COMPLETED"
            assert tasks[third]["state"] == "TASK_STATE_REJECTED"
            grants = {row["id"]: row for row in await owner.grants()}
            assert grants[tasks[first]["grant_id"]]["limit_calls"] == 3
            assert grants[tasks[second]["grant_id"]]["limit_calls"] == 2
            return tasks[second]["grant_id"]

    grant_id = asyncio.run(verify())
    subprocess.run([cli, "grants", "revoke", grant_id, *commands], check=True, timeout=10)
    assert wallet.invoke(grant_id=grant_id, key="second.csv").status_code == 403


@pytest.fixture
def tls_provider(tmp_path):
    """An isolated provider with a fresh test CA. No system trust changes."""
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp_path, check=True, stderr=subprocess.PIPE)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Fixture CA",
            "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=fixture",
            "-keyout", "server.key", "-out", "server.csr")
    (tmp_path / "extensions").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "1", "-extfile", "extensions", "-out", "server.pem")
    requests = []

    class Provider(BaseHTTPRequestHandler):
        def do_HEAD(self):
            requests.append((self.command, self.path, self.headers.get("Authorization")))
            self.send_response(302)
            self.send_header("Location", "/unexpected")
            self.end_headers()

        def do_POST(self):
            requests.append((self.command, self.path, self.headers.get("Authorization")))
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            result = {"id": 7, "html_url": "https://git.example/comment/7"}
            if self.path == "/mcp":
                assert payload["method"] == "tools/call"
                result = {"jsonrpc": "2.0", "id": payload["id"], "result": {"structuredContent": result}}
            body = json.dumps(result).encode()
            self.send_response(200 if self.path == "/mcp" else 201)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "server.pem", tmp_path / "server.key")
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://localhost:{server.server_port}", (tmp_path / "ca.pem").read_text(), requests
        finally:
            server.shutdown()
            thread.join()


def test_private_network_review_dispatch_and_handoff(wallet, tls_provider, tmp_path):
    origin, ca, calls = tls_provider
    manifest = json.loads((ROOT / "tests/fixtures/packs/github/github.issue.comment.v1.json").read_text())
    manifest["origin"] = origin
    path = tmp_path / "operation.json"
    path.write_text(json.dumps(manifest))
    wallet.stop()
    wallet.command(wallet.wallet_dir, "manifest", "add", str(path))
    mcp = manifest | {
        "operation": "github.issue.mcp.v1", "transport": "mcp_http", "tool": "post",
        "protocol_version": "2025-11-25", "path_template": "/mcp", "param_bindings": {}, "success_status": 200,
        "upstream_output_schema": {"type": "object", "additionalProperties": False, "required": ["id", "html_url"],
                                   "properties": {"id": {"type": "integer"}, "html_url": {"type": "string"}}},
    }
    path.write_text(json.dumps(mcp))
    wallet.command(wallet.wallet_dir, "manifest", "add", str(path))
    wallet.start()

    addresses = sorted({a[4][0] for a in socket.getaddrinfo("localhost", 443, type=socket.SOCK_STREAM)})
    network = {"access": "loopback", "allowed_addresses": addresses}
    credential = {"type": "http_auth", "origin": origin, "provider": "github",
                  "auth": {"scheme": "bearer", "token": "fixture-only"}}
    target = {"owner": "org", "repo": "project", "issue": 1}

    async def run():
        async with wallet.owner() as owner:
            with pytest.raises(OwnerError):
                await owner.add_account("public", credential)
            await owner.add_account("no-ca", credential | {"network": network})
            await owner.add_account("git", credential | {"network": network | {"ca_pem": ca}})
            await owner.add_account("wrong-name", credential | {
                "origin": origin.replace("localhost", "127.0.0.1"),
                "network": {"access": "loopback", "allowed_addresses": ["127.0.0.1"], "ca_pem": ca},
            })
            with pytest.raises(OwnerError):
                await owner.review_network("wrong-name")
            assert not calls
            await owner.connect(wallet.envelope())
            grant = await owner.create_grant({
                "agent_did": wallet.agent_did, "credential_handle": "git", "op": manifest["operation"],
                "target": target, "limit_calls": 5, "expires_at": int(time.time()) + 600,
            })

            def invoke():
                return wallet.invoke(operation=manifest["operation"], grant_id=grant["id"],
                                     args=target | {"body": "hello"}).json()["result"]["task"]["status"]["state"]

            assert invoke() != "TASK_STATE_COMPLETED"
            assert not calls
            assert (await owner.grants())[0]["used_calls"] == 0
            review = await owner.review_network("git")
            assert sorted(review["addresses"]) == addresses and review["origin"] == origin
            assert review["ca_sha256"] == hashlib.sha256(ca.encode()).hexdigest()
            assert calls == [("HEAD", "/", None)]
            with pytest.raises(OwnerError):
                await owner.trust_network("git", "unreviewed")
            confirmed = json.loads(wallet.command(wallet.wallet_dir, "--owner-url", wallet.owner_url + "/api/v1",
                                                   "owner", "accounts", "trust-network", "git",
                                                   "--review-id", review["review_id"]))
            assert confirmed["network_approved"]
            assert calls == [("HEAD", "/", None)] * 2
            with pytest.raises(OwnerError):
                await owner.review_network("no-ca")
            assert invoke() == "TASK_STATE_COMPLETED"
            assert calls[-1] == ("POST", "/repos/org/project/issues/1/comments", "Bearer fixture-only")
            await owner.revoke_network("git")
            with pytest.raises(OwnerError):
                await owner.trust_network("git", review["review_id"])
            assert invoke() != "TASK_STATE_COMPLETED"
            assert len(calls) == 3
            assert (await owner.grants())[0]["used_calls"] == 1
            await owner.trust_network("git", (await owner.review_network("git"))["review_id"])
        wallet.stop()
        wallet.start()
        async with wallet.owner() as owner:
            assert (await owner.review_network("git"))["approved"]
            old = (await owner.review_network("git"))["review_id"]
        wallet.stop()
        bundle = tmp_path / "handoff.age"
        wallet.command(wallet.wallet_dir, "export", str(bundle), "--handoff")
        wallet.wallet_dir = tmp_path / "destination"
        wallet.command(wallet.wallet_dir, "restore", str(bundle), "--resume-handoff")
        wallet.start()
        async with wallet.owner() as owner:
            before = len(calls)
            assert invoke() != "TASK_STATE_COMPLETED"
            assert len(calls) == before
            with pytest.raises(OwnerError):
                await owner.trust_network("git", old)
            review = await owner.review_network("git")
            assert not review["approved"]
            await owner.trust_network("git", review["review_id"])
            assert invoke() == "TASK_STATE_COMPLETED"
            assert (await owner.grants())[0]["used_calls"] == 2
            mcp_grant = await owner.create_grant({
                "agent_did": wallet.agent_did, "credential_handle": "git", "op": mcp["operation"],
                "target": target, "limit_calls": 1, "expires_at": int(time.time()) + 600,
            })
            result = wallet.invoke(operation=mcp["operation"], grant_id=mcp_grant["id"],
                                   args=target | {"body": "hello"}).json()
            assert result["result"]["task"]["status"]["state"] == "TASK_STATE_COMPLETED"
            assert calls[-1] == ("POST", "/mcp", "Bearer fixture-only")

    asyncio.run(run())
