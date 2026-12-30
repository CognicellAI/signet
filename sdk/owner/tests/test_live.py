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
    "type": "sigv4", "provider":"s3","service":"s3", "region": "us-east-1", "endpoint": "https://s3.example.test",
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
            self.wallet_dir, "wallet", "create", "--unprotected", "--address", "https://wallet.example.test",
            "--service-url", self.public_url + "/a2a",
        )
        for pack in ("s3", "stripe"):
            self.command(self.wallet_dir, "pack", "add", str(ROOT / "tests/fixtures/packs" / pack), "--allow-unsigned")
        self.agent_did = self.command(self.agent_dir, "wallet", "create", "--unprotected", "--address", "https://agent.example.test")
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
            self.wallet_dir, "wallet", "start", "--listen", f"127.0.0.1:{self.public_port}",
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
            payload["jit_grant"] = {"reason": "Read fixture report", "requested_budget_max": None, "requested_limit": calls, "requested_ttl_secs": 600}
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


async def reviewed(owner, **change):
    plan = await owner.prepare(change)
    assert not plan["errors"] and len(plan["review_digest"]) == 64
    confirmed = await owner.confirm(change, plan["review_digest"], confirm_delete=change.get("delete"))
    return confirmed["issued"] or confirmed["published"] or confirmed["rebound"]


def test_live_sdk_routes_and_restart(wallet):
    directory = ROOT / "packs" / "linear"
    index = json.loads((directory / "pack.json").read_text())
    manifest_set = {row["file"]: json.loads((directory / row["file"]).read_text()) for row in index["operations"]}

    async def run():
        async with wallet.owner() as owner:
            assert (await owner.wallet())["wallet_did"] == wallet.did
            updated = await owner.update_settings({"wallet_labels": {"tier": "test"}})
            assert updated["authorization"]["wallet_labels"] == {"tier": "test"}
            assert {pack["pack_id"] for pack in await owner.packs()} == {"s3", "stripe"}
            receipt = await owner.install_pack({"bundle": {"index": index, "manifests": manifest_set}, "allow_unsigned": True})
            assert receipt["pack_sha256"] in {pack["pack_sha256"] for pack in await owner.packs()}
            assert await owner.policies() == []
            code = 'forbid(principal,action,resource) when { context.phase == "fixture" };'
            await reviewed(owner, policy={"policy_id": "fixture", "source": code, "enabled": False})
            assert (await owner.policies())[0]["policy_id"] == "fixture"
            await reviewed(owner, delete="fixture")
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
            grant = await reviewed(owner, grant={
                "agent_did": wallet.agent_did, "credential_handle": "fixture", "op": OPERATION,
                "target": TARGET, "limit_calls": 2, "budget_max": None, "step_up": False, "expires_at": int(time.time()) + 300,
            })
            assert (await owner.grants())[0]["id"] == grant["id"]
            binding = {"policy_id": "cap", "policy_revision": "1"}
            await reviewed(owner, policy={**binding, "enabled": False, "source":
                '@max_artifact_ttl("19") permit(principal,action == Action::"s3.presign.get.v1",resource);'})
            rebound = await reviewed(owner, rebind=[{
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
            await owner.add_account("metered", {"type":"http_auth","origin":"https://api.stripe.com","provider":"stripe","auth":{"scheme":"bearer","token":"fixture-only"}})
            root = ROOT / "packs" / "slack"
            index = json.loads((root / "pack.json").read_bytes())
            manifests = {r["file"]: json.loads((root / r["file"]).read_bytes()) for r in index["operations"]}
            await owner.install_pack({"bundle":{"index":index,"manifests":manifests},"allow_unsigned":True})
            account = json.loads((ROOT / "tests/fixtures/packs/slack.json").read_bytes())["operations"][0]["account"]
            await owner.add_account(account["handle"], account["credential"])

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
            # Review the immediate invocation and future grant scope separately.
            playwright.expect(page.get_by_text("report.csv", exact=True)).to_have_count(2)
            playwright.expect(page.get_by_text("Future access.key", exact=True)).to_be_visible()
            page.get_by_text("Narrow request").click()
            decision = page.locator("details").filter(has_text="Narrow request")
            decision.get_by_label("Provider credential").select_option("fixture")
            decision.get_by_label("Call limit").fill("2")
            decision.get_by_role("button", name="Approve narrower limits").click()
            playwright.expect(page.get_by_text("TASK_STATE_COMPLETED", exact=False)).to_be_visible()
            page.get_by_role("link", name="Give access").click()
            article = page.locator("#issued + article")
            grant_id = article.locator("code").inner_text()
            article.get_by_role("link", name="Clone permission").click()
            playwright.expect(page.locator("#successor")).to_be_visible()
            draft = json.loads(page.locator("#document").input_value())
            assert draft["target"] == TARGET and draft["limit_calls"] == 2
            assert "used_calls" not in draft and "id" not in draft
            page.locator("#renew-minutes").fill("30")
            page.locator("#update-expiry").click()
            page.locator("#prepare").click()
            playwright.expect(page.locator("#impact")).to_contain_text("Overlapping grants")
            page.get_by_role("link", name="Give access").click()
            article.locator("summary").filter(has_text="Revoke grant").click()
            article.get_by_label(f"Type {grant_id} to confirm").fill(grant_id)
            article.get_by_role("button", name="Revoke grant").click()
            playwright.expect(page.get_by_text("Revoked", exact=True)).to_be_visible()
            # Simulate a compatible operation update between load and preparation.
            def stale_description(route):
                response = route.fetch()
                old = response.json()
                old["description_digest"] = "stale"
                operation = next(o for o in old["operations"] if o["operation"] == "slack.chat.post.v1")
                operation["output_schema"]["properties"] = {"obsolete": {"type":"string"}}
                route.fulfill(response=response, json=old)

            page.route("**/studio/load", stale_description, times=1)
            page.reload()
            page.locator("#operation").select_option("slack.chat.post.v1")
            playwright.expect(page.locator("#output")).to_contain_text("obsolete")
            page.locator("#agent").select_option(wallet.agent_did)
            page.locator("#account").select_option("verify")
            page.locator('#target [data-name="channel"]').fill("C-incident")
            playwright.expect(page.locator("#freedom")).to_contain_text("text")
            playwright.expect(page.locator("#calls")).to_have_value("1")
            playwright.expect(page.locator("#always")).to_be_checked()
            page.locator("#always").uncheck()
            page.locator("#calls").fill("2")
            page.locator("#zone").fill("America/Chicago")
            page.locator("#deadline").fill("2030-12-19T00:00")
            page.locator("#intent").select_option("publish")
            page.locator("#pid").fill("review-post")
            page.locator("#rev").fill("1")
            page.locator("#compile").press("Enter")
            page.locator("#prepare").click()
            playwright.expect(page.locator("#problem")).to_contain_text("Operation descriptions changed")
            playwright.expect(page.locator("#commit")).to_be_disabled()
            playwright.expect(page.locator("#output")).not_to_contain_text("obsolete")
            playwright.expect(page.locator('#target [data-name="channel"]')).to_have_value("C-incident")
            page.locator("#compile").click()
            page.locator("#pin").uncheck()
            page.locator("#prepare").click()
            playwright.expect(page.locator("#impact")).to_contain_text("does not apply to this grant")
            playwright.expect(page.locator("#impact")).not_to_contain_text("Ask for approval")
            page.locator("#pin").check()
            page.locator('#args [data-name="channel"]').fill("C-incident")
            page.locator('#args [data-name="text"]').fill("Status")
            page.locator("#simulate").click()
            playwright.expect(page.locator("#outcomes")).to_contain_text("Needs your approval")
            page.get_by_role("button",name="If I approve once").click()
            playwright.expect(page.locator("#outcomes")).to_contain_text("Allowed locally")
            page.locator("#prepare").click()
            playwright.expect(page.locator("#commit")).to_be_enabled()
            page.locator("#unlimited-calls").check()
            page.locator("#unlimited-time").check()
            page.locator("#prepare").click()
            playwright.expect(page.locator("#commit")).to_be_enabled()
            page.locator("#commit").click()
            playwright.expect(page.locator("#problem")).to_contain_text("Confirm each uncapped limit")
            page.locator('input[data-consent][value="no_call_limit"]').check()
            page.locator('input[data-consent][value="no_expiry"]').check()
            page.locator("#commit").click()
            playwright.expect(page.locator("#receipt")).to_contain_text("0 calls used")
            page.get_by_role("link", name="Give access").click()
            page.locator("#operation").select_option("stripe.refund.create.v1")
            page.locator("#agent").select_option(wallet.agent_did)
            page.locator("#account").select_option("metered")
            page.locator('#target [data-name="max_amount_cents"]').fill("200000")
            page.locator('#target [data-name="currency"]').fill("usd")
            page.locator("#always").uncheck()
            page.locator("#budget").fill("2000.00")
            page.locator("#calls").fill("2")
            page.locator("#deadline").fill("2030-12-19T00:00")
            page.locator("#intent").select_option("publish")
            page.locator("#pid").fill("review-amount")
            page.locator("#rev").fill("1")
            page.locator("#condition").select_option("choice:reason")
            page.locator("#operand select").select_option("duplicate")
            page.locator("#compile").click()
            page.locator("#validate").click()
            playwright.expect(page.locator("#diagnostic")).to_contain_text("Validated")
            page.locator("#condition").select_option("amount")
            page.locator("#operand input").fill("1000.00")
            page.locator("#compile").click()
            unit = page.locator('#target [data-name="currency"]')
            unit.fill("eur")
            page.locator("#prepare").click()
            playwright.expect(page.locator("#problem")).to_contain_text("currency does not match operation unit")
            playwright.expect(page.locator("#commit")).to_be_disabled()
            unit.fill("usd")
            page.locator('#args [data-name="amount_cents"]').fill("120000")
            page.locator("#at").fill(str(int(time.time())))
            page.locator("#spent").fill("90000")
            page.locator("#example").click()
            with page.expect_response("**/studio/simulate") as simulation:
                page.locator("#suite-run").click()
            browser_cases = simulation.value.json()["results"]
            playwright.expect(page.locator("#outcomes")).to_contain_text("extra 100.00 USD")
            playwright.expect(page.get_by_role("button",name="If I approve once")).to_have_count(0)
            with page.expect_response("**/studio/prepare") as prepared:
                page.locator("#prepare").click()
            browser_plan = prepared.value.json()
            playwright.expect(page.locator("#commit")).to_be_enabled()
            reviewed_digest = page.locator("#impact > code").inner_text()
            change = json.loads(page.locator("#impact > details").filter(has_text="Exact reviewed change").locator("pre").text_content())
            suite = {"change":change,"scenarios":json.loads(page.locator("#cases").input_value())}
            file = wallet.wallet_dir.parent / "approval-check.json"
            file.write_text(json.dumps(change))
            review = subprocess.run([wallet.binary, "policy", "prepare", str(file), "--dir", str(wallet.wallet_dir),
                                     "--owner-url", wallet.owner_url + "/api/v1"], check=True, text=True, capture_output=True)
            cli_plan = json.loads(review.stdout)
            for key in ("change", "review_digest", "prior_snapshot_digest", "limit_review", "required_acknowledgements",
                        "authority", "warnings", "after", "inspection"):
                assert cli_plan[key] == browser_plan[key], key
            file.write_text(json.dumps(suite))
            result = subprocess.run([wallet.binary, "grant", "simulate",
                                     str(file), "--dir", str(wallet.wallet_dir), "--owner-url",wallet.owner_url+"/api/v1"],
                                    check=True, text=True, capture_output=True)
            compared = json.loads(result.stdout)
            assert compared["review_digest"] == reviewed_digest
            for cli_case, web_case in zip(compared["results"], browser_cases, strict=True):
                for side in ("current", "candidate"):
                    assert cli_case[side] == web_case[side]
            assert "extra 100.00 USD" in result.stdout
            assert compared["results"][0]["candidate"]["reason_code"] == "grant_budget_exceeded"
            page.locator("#load-case").click()
            page.locator("#spent").fill("0")
            page.locator("#update-case").click()
            page.locator("#suite-run").click()
            playwright.expect(page.locator("#outcomes")).to_contain_text("Needs your approval")
            case = dict(suite["scenarios"][0], agent_did="did:example:second", op=change["grant"]["op"])
            case.pop("grant_id")
            page.locator("#cases").fill(json.dumps([case]))
            page.locator("#load-case").click()
            playwright.expect(page.locator("#case-agent")).to_have_value(case["agent_did"])
            page.locator("#spent").fill("77")
            page.locator("#update-case").click()
            assert json.loads(page.locator("#cases").input_value()) == [dict(case, budget_spent=77)]
            page.locator("#case-agent").fill("")
            page.locator("#simulate").click()
            playwright.expect(page.locator("#problem")).to_contain_text("Select a grant or agent")
            page.get_by_role("link", name="Policy Studio").click()
            page.locator("#operation").select_option(OPERATION)
            page.get_by_label("Policy ID", exact=True).fill("test-bound")
            page.get_by_label("Immutable revision").fill("1")
            page.locator("#effect").select_option("max_artifact_ttl")
            page.locator("#bound").fill("19")
            page.locator("#compile").press("Enter")
            page.locator("#validate").click()
            playwright.expect(page.locator("#diagnostic")).to_contain_text("Validated")
            original = page.locator("#highlight").text_content()
            page.get_by_label("Interface").select_option("Native Cedar")
            page.locator("#source").fill(original + " broken")
            page.locator("#validate").click()
            playwright.expect(page.locator("#problem")).to_be_focused()
            playwright.expect(page.locator("#source")).to_have_value(original + " broken")
            imported = "// Ω preserve bytes"+chr(13)+chr(10)+original
            page.locator("#import").set_input_files({"name":"test.cedar","mimeType":"text/plain","buffer":imported.encode()})
            playwright.expect(page.locator("#source")).to_have_value(imported.replace(chr(13),""))
            page.get_by_label("Interface").select_option("Guided")
            playwright.expect(page.locator("#compile")).to_be_disabled()
            page.locator("#prepare").click()
            playwright.expect(page.locator("#impact")).to_contain_text("Unattached")
            page.locator("#commit").click()
            playwright.expect(page.locator("#receipt")).to_contain_text("confirmed")
            async def verify_source():
                async with wallet.owner() as client:
                    assert (await client.export_policy("test-bound", "1"))["source"] == imported
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor() as pool:
                pool.submit(asyncio.run, verify_source()).result()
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
    commands = ["--dir", str(wallet.wallet_dir), "--owner-url", wallet.owner_url + "/api/v1"]
    cli = wallet.binary
    with pexpect.spawn(str(cli), ["approval","watch", *commands], encoding="utf-8", timeout=30) as terminal:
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
        terminal.expect("Allow future calls")
        terminal.sendline("n")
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
        terminal.expect("Allow future calls")
        terminal.sendline("n")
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
    subprocess.run([cli, "grant", "revoke", grant_id, *commands], check=True, timeout=10)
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
            grant = await reviewed(owner, grant={
                "agent_did": wallet.agent_did, "credential_handle": "git", "op": manifest["operation"],
                "target": target, "limit_calls": 5, "budget_max": None, "step_up": False, "expires_at": int(time.time()) + 600,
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
                                                   "account", "trust-network", "git",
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
            mcp_grant = await reviewed(owner, grant={
                "agent_did": wallet.agent_did, "credential_handle": "git", "op": mcp["operation"],
                "target": target, "limit_calls": 1, "budget_max": None, "step_up": False, "expires_at": int(time.time()) + 600,
            })
            result = wallet.invoke(operation=mcp["operation"], grant_id=mcp_grant["id"],
                                   args=target | {"body": "hello"}).json()
            assert result["result"]["task"]["status"]["state"] == "TASK_STATE_COMPLETED"
            assert calls[-1] == ("POST", "/mcp", "Bearer fixture-only")

    asyncio.run(run())


def test_external_pack_owner_contract(wallet):
    """Optional downstream fixture, supplied outside this repository."""
    if not os.environ.get("SIGNET_CONSUMER_PACK"):
        pytest.skip("Set SIGNET_CONSUMER_PACK to the directory with pack/ and fixtures.json")
    root = Path(os.environ["SIGNET_CONSUMER_PACK"])
    index = json.loads((root / "pack" / "pack.json").read_bytes())
    manifests = {row["file"]: json.loads((root / "pack" / row["file"]).read_bytes()) for row in index["operations"]}
    fixtures = json.loads((root / "fixtures.json").read_bytes())["operations"]

    async def run():
        async with wallet.owner() as client:
            await client.install_pack({"bundle":{"index":index,"manifests":manifests},"allow_unsigned":True})
            await client.connect(wallet.envelope())
            descriptions = {o["operation"]:o for o in (await client.describe())["operations"]}
            handles = set()
            for n, fixture in enumerate(fixtures):
                operation = manifests[fixture["manifest"]]["operation"]
                spec = descriptions[operation]
                assert spec["manifest_sha256"] and spec["cedar_schema"][""]["actions"][operation]
                if "max_artifact_ttl" not in spec["obligations"]:
                    unsupported = {"policy_id":"unsupported",
                                   "source":f'@max_artifact_ttl("19") permit(principal,action == Action::"{operation}",resource);'}
                    with pytest.raises(OwnerError):
                        await client.validate(unsupported)
                    with pytest.raises(OwnerError):
                        await client.prepare({"policy":unsupported})
                account = fixture["account"]
                if account["handle"] not in handles:
                    await client.add_account(account["handle"], account["credential"])
                    handles.add(account["handle"])
                grant = {"agent_did":wallet.agent_did, "op":operation, "credential_handle":account["handle"],
                         "limit_calls":2, "budget_max": None, "step_up": False, "expires_at":int(time.time())+600, "target":fixture["grant"]["target"]}
                grant["attachments"] = [{"policy_id":f"review{n}","policy_revision":"1"}]
                policy = dict(grant["attachments"][0], source=f'@effect("step_up") forbid(principal,action == Action::"{operation}",resource) when {{ !context.approved_step_ups.contains("review{n}@1") }};')
                change = {"policy":policy,"grant":grant}
                await client.validate(policy)
                case = {"grant_id":"$new","args":fixture["cases"][0]["args"],"if_approved":True}
                preview = await client.simulate(change,[case])
                candidate = preview["results"][0]["candidate"]
                assert candidate["verdict"] == "step_up", preview
                assert candidate["if_approved"]["verdict"] == "allow"
                plan = await client.prepare(change)
                assert plan["review_digest"] == preview["review_digest"]
                acks = {"0": ["no_budget_limit"]} if spec["meta"]["budget_field"] else {}
                g = (await client.confirm(change, plan["review_digest"], acknowledgements=acks))["issued"]
                assert g["manifest_sha256"] == spec["manifest_sha256"]
                case["grant_id"] = g["id"]
                live = (await client.simulate({}, [case]))["results"][0]["current"]
                assert live["step_up_policy_ids"] == candidate["step_up_policy_ids"] and live["evidence"]["used_calls"] == 0
            assert not await client.tasks()

    asyncio.run(run())


def test_visual_travel_rule_in_native_editor():
    """Run the counted travel fixture with the live SDK and a fresh browser."""
    if not os.environ.get("SIGNET_BIN"):
        pytest.skip("Set SIGNET_BIN to run live wallet checks")
    pytest.importorskip("playwright.async_api")
    result = subprocess.run(
        ["cargo", "test", "--locked", "--lib", "providers::owner_fixture::owner_travel", "--", "--exact"],
        cwd=ROOT, env=dict(os.environ, SIGNET_TRAVEL_PYTHON=sys.executable), check=True,
        stdout=subprocess.PIPE, text=True,
    )
    assert "1 passed" in result.stdout

def test_local_socket_profile_and_companion(tmp_path, monkeypatch):
    """Exercise the real Unix listener with both independent client transports."""
    if sys.platform not in {"darwin", "linux"} or not os.environ.get("SIGNET_BIN"):
        pytest.skip("Needs a Unix Signet binary")
    import tempfile
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        root = Path(directory)
        wallet = root / "profile"
        key = root / "pass"
        key.write_text(secrets.token_urlsafe(32))
        key.chmod(0o600)
        env = dict(os.environ, HOME=directory, SIGNET_PROFILE="sandbox")
        binary = str(Path(os.environ["SIGNET_BIN"]).resolve())
        def run(*args):
            return subprocess.run([binary, *args], check=True, env=env, capture_output=True, text=True, timeout=30).stdout
        profile = json.loads(run("configure", "set", str(wallet), "--display", "table"))
        assert profile["registry"] == "https://registry.signetlock.dev"
        history = root / "mirror"
        history.mkdir()
        assert json.loads(run("configure","history",str(history)))["history_dir"] == str(history.resolve())
        did = run("--passphrase-file", str(key), "wallet", "create", "--unprotected", "--address", "https://local.example.test").strip()
        assert json.loads(run("configure","get"))["history_dir"] == str(history.resolve())
        process = subprocess.Popen([binary, "--passphrase-file", str(key), "wallet", "start",
                                    "--listen", f"127.0.0.1:{free_port()}"], env=env)
        try:
            wait_for(lambda: (wallet/"owner.token").exists() and (wallet/"owner.sock").is_socket(), process)
            assert json.loads(run("wallet","status"))["wallet_did"] == did
            async def exercise():
                async with OwnerClient(wallet_dir=wallet) as client:
                    assert (await client.wallet())["wallet_did"] == did
                    assert await client.accounts() == []
            asyncio.run(exercise())
            assert json.loads(run("configure", "get"))["output"] == "table"
            with monkeypatch.context() as scoped:
                scoped.setattr("signet_owner.local_transport.peer_uid", lambda sock: os.getuid() + 1)
                with pytest.raises(httpx.ConnectError):
                    asyncio.run(exercise())
            (wallet / "owner.sock").chmod(0o666)
            with pytest.raises(subprocess.CalledProcessError):
                run("wallet","status")
            with pytest.raises(httpx.ConnectError):
                asyncio.run(exercise())
        finally:
            process.terminate()
            process.wait(timeout=10)

def test_interactive_grant_from_scratch_then_revoke(wallet):
    pexpect = pytest.importorskip("pexpect")
    async def setup():
        async with wallet.owner() as client:
            await client.add_account("reports", CREDENTIAL)
            await client.connect(wallet.envelope())
    asyncio.run(setup())
    flags = ["--dir", str(wallet.wallet_dir), "--owner-url", wallet.owner_url + "/api/v1"]
    args = ["grant", "create", "--cli-auto-prompt", *flags]
    with pexpect.spawn(wallet.binary, args, encoding="utf-8", timeout=20) as term:
        for prompt, reply in [("Caller DID", "1"), ("Connected account", "1"),
                              ("Operation >", "1"),
                              ("bucket (", "fixture-bucket"), ("key (", "report.csv"),
                              ("Maximum calls", "3"), ("Duration,", "30m"),
                              ("Always require", "always"), ("Show full review", "n"),
                              ("Apply exactly", "y")]:
            term.expect_exact(prompt)
            term.sendline(reply)
        term.expect(pexpect.EOF)
    async def verify():
        async with wallet.owner() as client:
            grant, = await client.grants()
            assert grant["target"] == TARGET
            assert grant["limit_calls"] == 3 and grant["step_up"]
            assert grant["agent_did"] == wallet.agent_did
            await client.revoke(grant["id"])
            return grant["id"]
    grant = asyncio.run(verify())
    assert wallet.invoke(grant_id=grant).status_code == 403
    rejected = subprocess.run([wallet.binary, "policy", "delete", "sample", "--no-cli-auto-prompt", *flags],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert rejected.returncode != 0


def test_setup_create_install_and_explicit_start():
    import re
    import tempfile
    from starlette.testclient import TestClient
    from signet_owner.launch import Launcher
    from signet_owner.web import make_app

    if not os.environ.get("SIGNET_BIN") or sys.platform not in {"darwin", "linux"}:
        pytest.skip("Needs a Unix Signet binary")
    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        wallet = Path(directory) / "local"
        example = ROOT / "tests/fixtures/packs/stripe"
        index = json.loads((example / "pack.json").read_bytes())
        manifests = {op["file"]: json.loads((example / op["file"]).read_bytes()) for op in index["operations"]}
        bundle = Path(directory) / "example.json"
        bundle.write_text(json.dumps(dict(index=index, manifests=manifests)))
        launcher = Launcher(os.environ["SIGNET_BIN"], wallet, free_port(), bundle)
        origin = "http://127.0.0.1:8092"
        headers = {"Origin": origin}
        app = make_app(OwnerClient(wallet_dir=wallet), 8092, "setup-test", launcher=launcher)
        with TestClient(app, base_url=origin) as browser:
            assert browser.get("/setup").status_code == 401
            assert browser.post("/login", data={"login":"setup-test"}, headers=headers).status_code == 204
            assert browser.post("/setup", data={"csrf":"invalid"}, headers=headers).status_code == 403
            assert browser.post("/studio/load", headers=headers).status_code == 409
            password = secrets.token_urlsafe(32)

            def launch(action, **fields):
                page = browser.get("/wallet")
                csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
                response = browser.post("/setup", headers=headers,
                                        data=dict(action=action, csrf=csrf, password=password, **fields))
                assert password not in response.text
                return response

            address = "https://setup.example.test"
            assert launch("create", address=address, repeat="wrong").status_code == 400
            assert not wallet.exists()
            assert launch("create", address=address, repeat=password, development="on", unprotected="on").is_success
            assert (wallet / "wallet.age").exists() and not (wallet / "owner.token").exists()
            assert launch("install", pin="bad").status_code == 400
            assert launch("install", pin=hashlib.sha256(bundle.read_bytes()).hexdigest()).is_success
            assert not (wallet / "owner.token").exists()
            assert "Wallet DID" in launch("start").text
            assert browser.get("/setup").status_code == 409
            child = launcher.child
            assert child.returncode is None
        assert child.returncode is not None


def test_saved_plan_replay_and_renewal(wallet, tmp_path):
    pexpect = pytest.importorskip("pexpect")
    async def setup():
        async with wallet.owner() as client:
            await client.add_account("reports", CREDENTIAL)
            await client.connect(wallet.envelope())
    asyncio.run(setup())
    flags = ["--dir", str(wallet.wallet_dir), "--owner-url", wallet.owner_url + "/api/v1"]
    def run(*args):
        return subprocess.run([wallet.binary, *args, *flags], capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
    def confirm(*args):
        with pexpect.spawn(wallet.binary, [*args, *flags], encoding="utf-8", timeout=15) as term:
            term.expect_exact("Show full review")
            term.sendline("n")
            term.expect_exact("Apply exactly")
            term.sendline("y")
            term.expect(pexpect.EOF)
        assert term.exitstatus == 0
    draft, plan = str(tmp_path / "change.json"), str(tmp_path / "plan.json")
    Path(draft).write_text(json.dumps({"grant":dict(agent_did=wallet.agent_did,credential_handle="reports",
        op=OPERATION,target=TARGET,limit_calls=1,budget_max=None,step_up=True,expires_at=int(time.time())+5)}))
    assert run("plan",draft,"--out",plan).returncode == 0
    confirm("apply",plan)
    assert run("apply",plan).returncode != 0
    original, = json.loads(run("grant","list").stdout)["grants"]
    time.sleep(max(0,original["expires_at"]-time.time()+0.1))
    confirm("grant","renew",original["id"],"--ttl","2h")
    rows = json.loads(run("grant","list").stdout)["grants"]
    assert len(rows) == 2 and original in rows
    successor, = [r for r in rows if r["id"] != original["id"]]
    assert successor["target"] == original["target"] and successor["step_up"]
    assert successor["expires_at"] > original["expires_at"]+7100


def test_bridge_recovers_after_offline_start(wallet):
    bridge = os.getenv("SIGNET_MCP_BRIDGE")
    if not bridge:
        pytest.skip("Set SIGNET_MCP_BRIDGE to the standalone binary")
    async def exercise():
        async with wallet.owner() as client:
            await client.add_account("reports", CREDENTIAL)
            await client.connect(wallet.envelope())
            await client.put_listings(wallet.agent_did, [OPERATION])
        wallet.stop()
        cmd = [bridge, "--wallet", wallet.did, "--endpoint", wallet.public_url+"/a2a",
               "--agent-did",wallet.agent_did,"--agent-dir",str(wallet.agent_dir),
               "--passphrase-file",str(wallet.secret_file),"--allow-loopback","--signet",wallet.binary]
        process = await asyncio.create_subprocess_exec(*cmd,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE)
        async def request(i,method):
            process.stdin.write((json.dumps(dict(jsonrpc="2.0",id=i,method=method,params={}))+"\n").encode())
            while True:
                frame=json.loads(await asyncio.wait_for(process.stdout.readline(),30))
                if frame.get("id")==i:
                    return frame["result"]
        try:
            assert (await request(1,"initialize"))["capabilities"]["tools"]["listChanged"]
            tools=(await request(2,"tools/list"))["tools"]
            assert [tool["name"] for tool in tools] == ["signet.get_task"]
            wallet.start()
            event=json.loads(await asyncio.wait_for(process.stdout.readline(),50))
            assert event["method"] == "notifications/tools/list_changed"
            tools=(await request(3,"tools/list"))["tools"]
            assert any(t["name"].endswith(OPERATION) for t in tools)
            result=subprocess.run([*cmd,"--doctor"],capture_output=True,check=True,timeout=30)
            assert OPERATION in json.loads(result.stdout)["operations"]
        finally:
            process.stdin.close()
            await asyncio.wait_for(process.wait(),10)
    asyncio.run(exercise())


def protect_wallet(wallet, tmp_path):
    wallet.stop()
    private, public = tmp_path / "signer", tmp_path / "owner.json"
    wallet.command(wallet.wallet_dir, "wallet", "generate-owner-key",
                   "--private-out", str(private), "--public-out", str(public))
    wallet.command(wallet.wallet_dir, "wallet", "reset-owner", "--yes", "--owner-key", str(public))
    wallet.start()

    def sign(challenge):
        return json.loads(wallet.command(wallet.wallet_dir, "wallet", "sign-consent", "--key",
                                         str(private), "--challenge", "-", data=json.dumps(challenge).encode()))

    return sign


def test_protected_owner_journey(wallet, tmp_path):
    from signet_owner.client import PreparedConsent
    sign = protect_wallet(wallet, tmp_path)

    # Exercise the companion form, including CSRF and the separate signing step.
    import re
    from starlette.testclient import TestClient
    from signet_owner.web import make_app
    origin = "http://127.0.0.1:8092"
    headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
    with TestClient(make_app(wallet.owner(), 8092, "bootstrap"), base_url=origin) as browser:
        assert browser.post("/login", data={"login": "bootstrap"}, headers=headers).status_code == 204
        csrf = re.search(r'name="csrf" value="([^"]+)"', browser.get("/connect").text)[1]
        form = {"csrf": csrf, "handle": "browser-test", "credential": json.dumps(CREDENTIAL)}
        url = "/actions/add-account"
        assert browser.post(url, data=form, headers=headers).status_code == 400
        prepared = browser.post(url, data={**form, "prepare_owner": "1"}, headers=headers)
        assert CREDENTIAL["secret_key"] not in prepared.text
        assert prepared.json()["challenge"]["action"] == "account.connect"
        form["owner_proof"] = json.dumps(sign(prepared.json()))
        assert browser.post(url, data=form, headers=headers, follow_redirects=False).status_code == 303

    async def run():
        async with wallet.owner() as owner:
            async def exercise(action):
                with pytest.raises(OwnerError):
                    await action(owner)
                with pytest.raises(PreparedConsent) as pending:
                    await action(owner.with_consent(prepare_only=True))
                challenge = pending.value.challenge
                assert CREDENTIAL["secret_key"] not in json.dumps(challenge)
                return await action(owner.with_consent(proof=sign(challenge)))

            await exercise(lambda c: c.update_settings({"wallet_labels": {"tier": "test"}}))
            await exercise(lambda c: c.add_account("fixture", CREDENTIAL))
            envelope = wallet.envelope()
            await owner.inspect_connect(envelope)
            await exercise(lambda c: c.connect(envelope))
            await exercise(lambda c: c.put_listings(wallet.agent_did, [OPERATION]))
            assert await owner.listings(wallet.agent_did) == [OPERATION]
            change = {"grant": {
                "agent_did": wallet.agent_did, "credential_handle": "fixture", "op": OPERATION,
                "target": TARGET, "limit_calls": 2, "budget_max": None, "step_up": True,
                "expires_at": int(time.time()) + 300,
            }}
            plan = await owner.prepare(change)
            with pytest.raises(OwnerError):
                await owner.confirm(change, plan["review_digest"])
            assert not await owner.grants()
            result = await owner.confirm(change, plan["review_digest"],
                                         proof=sign(plan["authorization_challenge"]),
                                         acknowledgements=plan["required_acknowledgements"])
            grant = result["issued"]
            task = wallet.invoke(grant_id=grant["id"]).json()["result"]["task"]
            await exercise(lambda c: c.approve(task["id"]))
            assert (await owner.grants())[0]["used_calls"] == 1
            task = wallet.invoke(grant_id=grant["id"]).json()["result"]["task"]
            with pytest.raises(OwnerError):
                await owner.approve(task["id"])
            await owner.deny(task["id"])
            assert (await owner.grants())[0]["used_calls"] == 1
            await owner.revoke(grant["id"])
            assert (await owner.grants())[0]["revoked"]
            response = wallet.invoke(calls=1).json()
            assert "result" in response, response
            jit = response["result"]["task"]
            reviewed_at = int(time.time())
            await exercise(lambda c: c.approve(jit["id"], {"credential_handle": "fixture"},
                                                 reviewed_at=reviewed_at))
            assert any(g["used_calls"] == 1 and not g["revoked"] for g in await owner.grants())



    asyncio.run(run())


def test_protected_browser_grant_step_up_and_revoke(wallet, tmp_path):
    """The companion receives proofs, never the disposable external signing key."""
    playwright = pytest.importorskip("playwright.sync_api")

    async def provision():
        async with wallet.owner() as owner:
            await owner.add_account("fixture", CREDENTIAL)
            await owner.connect(wallet.envelope())

    asyncio.run(provision())
    sign = protect_wallet(wallet, tmp_path)
    port = free_port()
    companion = subprocess.Popen([
        sys.executable, "-m", "signet_owner.web", "--dir", str(wallet.wallet_dir),
        "--owner-url", wallet.owner_url, "--port", str(port), "--no-open",
    ], stdout=subprocess.PIPE, text=True)
    try:
        assert companion.stdout.readline().startswith("Signet Owner Companion")
        login = companion.stdout.readline().strip()
        wait_for(lambda: httpx.get(f"http://127.0.0.1:{port}/login", trust_env=False).is_success, companion)
        with playwright.sync_playwright() as driver:
            browser = driver.chromium.launch(channel="chrome")
            page = browser.new_page()
            page.set_default_timeout(8000)
            page.goto(login)
            access = page.get_by_role("link", name="Give access")
            access.click()
            page.locator("#operation").select_option(OPERATION)
            page.locator("#agent").select_option(wallet.agent_did)
            page.locator("#account").select_option("fixture")
            for field, value in TARGET.items():
                page.locator(f'#target [data-name="{field}"]').fill(value)
            page.locator("#calls").fill("2")
            page.locator("#always").check()
            with page.expect_response("**/studio/prepare") as prepared:
                page.locator("#prepare").click()
            review = prepared.value.json()
            assert not review["errors"], review["errors"]
            proof = sign(review["authorization_challenge"])
            page.locator("#decision-proof").fill(json.dumps(proof))
            playwright.expect(page.locator("#commit")).to_be_enabled()
            with page.expect_response("**/studio/confirm") as confirmed:
                page.locator("#commit").click()
            grant = confirmed.value.json()["issued"]
            assert grant["target"] == TARGET and grant["limit_calls"] == 2
            task = wallet.invoke(grant_id=grant["id"]).json()["result"]["task"]
            assert task["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"
            page.get_by_role("link", name="Approvals").click()
            form = page.locator('form[action="/actions/approve"]')
            form.locator("summary").click()
            form.get_by_role("button", name="Prepare challenge").click()
            challenge = form.locator("[data-owner-challenge]")
            playwright.expect(challenge).to_contain_text("approval_request_jws")
            form.get_by_label("Signed owner proof").fill(json.dumps(sign(json.loads(challenge.inner_text()))))
            form.get_by_role("button", name="Approve this invocation once").click()
            playwright.expect(page.get_by_text("TASK_STATE_COMPLETED", exact=False)).to_be_visible()
            access.click()
            article = page.locator("#issued + article")
            article.locator("summary").filter(has_text="Revoke grant").click()
            article.get_by_label(f"Type {grant['id']} to confirm").fill(grant["id"])
            article.get_by_role("button", name="Revoke grant").click()
            playwright.expect(page.get_by_text("Revoked", exact=True)).to_be_visible()
            browser.close()
        result = wallet.invoke(grant_id=grant["id"]).json()
        assert "error" in result, result

        async def verify():
            async with wallet.owner() as owner:
                current, = await owner.grants()
                assert current["revoked"] and current["used_calls"] == 1

        asyncio.run(verify())
    finally:
        companion.terminate()
        companion.wait(timeout=10)
