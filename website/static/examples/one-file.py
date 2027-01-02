"""Give a disposable local agent one signed download link. Requires Python 3."""
import json
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def find_signet():
    if binary := os.environ.get("SIGNET_BIN"):
        return Path(binary).resolve()
    local = Path.home() / ".local/bin/signet"
    if local.is_file():
        return local
    found = shutil.which("signet")
    if found:
        return Path(found)
    sys.exit("Signet binary not found. Install Signet or add it to PATH first.")


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def demo(signet, root):
    wallet, agent, password = root / "wallet", root / "agent", root / "pass"
    password.touch(mode=0o600)
    password.write_text(secrets.token_urlsafe(32))

    def cli(directory, *args, data=None):
        return subprocess.check_output(
            [str(signet), "--dir", str(directory), "--passphrase-file", str(password), *args],
            input=data,
        ).decode().strip()

    public = f"127.0.0.1:{port()}"
    owner = f"127.0.0.1:{port()}"
    endpoint = f"http://{public}/a2a"
    did = cli(wallet, "wallet", "create", "--unprotected", "--address", "https://demo-wallet.example", "--service-url", endpoint)
    pack = Path(os.environ.get("SIGNET_S3_PACK", "tests/fixtures/packs/s3"))
    if not pack.is_dir():
        sys.exit("Set SIGNET_S3_PACK to the reviewed example/s3 pack directory.")
    cli(wallet, "pack", "add", str(pack), "--allow-unsigned")
    caller = cli(agent, "wallet", "create", "--unprotected", "--address", "https://demo-agent.example")
    (root / cli(agent, "history-name", caller)).write_bytes((agent / "did.jsonl").read_bytes())

    def request(url, raw, headers):
        req = urllib.request.Request(url, raw, {"Content-Type": "application/json", **headers})
        try:
            with HTTP.open(req, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)

    def admin(path, value=None):
        status, result = request(
            f"http://{owner}/api/v1/" + path,
            json.dumps(value).encode() if value is not None else None,
            {"Authorization": "Bearer " + (wallet / "owner.token").read_text().strip()},
        )
        if status not in (200, 201):
            raise RuntimeError(f"Wallet owner API returned HTTP {status}")
        return result

    def ask(key="report.csv", **options):
        rid = secrets.token_urlsafe(18)
        data = dict(
            action="invoke",
            wallet_did=did,
            request_id=rid,
            op="s3.presign.get.v1",
            args={"bucket": "demo-reports", "key": key},
            **options,
        )
        raw = json.dumps({
            "jsonrpc": "2.0",
            "id": rid,
            "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "messageId": rid, "parts": [{"data": data}]}},
        }).encode()
        return request(
            endpoint,
            raw,
            {"Authorization": "Bearer " + cli(agent, "sign-request", "--wallet", did, data=raw), "A2A-Version": "1.0"},
        )

    proc = subprocess.Popen(
        [
            str(signet), "--dir", str(wallet), "--passphrase-file", str(password),
            "wallet", "start", "--listen", public, "--owner", owner, "--public-url", f"http://{public}",
            "--history-dir", str(root),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Demo wallet exited")
            try:
                with HTTP.open(f"http://{public}/.well-known/agent-card.json", timeout=1):
                    break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError("Demo wallet did not start")

        envelope = json.loads(
            cli(
                agent, "sign-connect", "--wallet", did,
                "--app-origin", "https://demo-agent.example",
                "--account-label", "Report demo",
                "--challenge=" + secrets.token_urlsafe(32),
                "--callback-url", "https://demo-agent.example/callback",
            )
        )
        admin("connect/confirm", envelope)
        admin(
            "accounts",
            {
                "handle": "demo-s3",
                "credential": {
                    "type": "sigv4", "provider": "s3", "service": "s3", "region": "us-east-1",
                    "endpoint": "https://s3.amazonaws.com",
                    "access_key": "AKIA_DEMO_ONLY", "secret_key": "demo-secret-never-leaves-wallet",
                },
            },
        )

        print(f"Paired agent: {caller}")
        code, result = ask(jit_grant={"reason": "Download report.csv", "requested_budget_max": None, "requested_limit": 3, "requested_ttl_secs": 300})
        task = result["result"]["task"]
        if code != 200 or task["status"]["state"] != "TASK_STATE_AUTH_REQUIRED":
            raise RuntimeError("Expected a paused request")

        print("\nAgent:  May I get 3 download links for demo-reports/report.csv?")
        print("Wallet: Paused — waiting for owner approval.")
        if input("Narrow to 2 links for report.csv and allow the second without a prompt? [y/N] ").strip().lower() not in ("y", "yes"):
            admin("tasks/" + task["id"] + "/deny", {})
            print("Owner declined. No link issued.")
            return

        review = next(t for t in admin("tasks")["tasks"] if t["id"] == task["id"])
        choices = {"credential_handle": "demo-s3", "limit_calls": 2, "step_up": False}
        now = int(time.time())
        raw = json.dumps([task["id"], review["canonical_request_digest"], review["decision"]["decision_id"],
                          now, [], choices], sort_keys=True, separators=(",", ":"))
        choices["consent"] = {"reviewed_at": now, "acknowledgements": [],
                              "review_digest": hashlib.sha256(raw.encode()).hexdigest()}
        done = admin("tasks/" + task["id"] + "/approve", choices)
        if done["state"] != "TASK_STATE_COMPLETED":
            raise RuntimeError("Expected the approved task to complete")

        artifact = done.get("artifact") or {}
        url = artifact.get("presigned_url", "")
        ttl = artifact.get("ttl_seconds", 60)
        print(f"\nWallet: Approved and narrowed (2 calls, report.csv only).")
        print(f"        Link 1 of 2 ({ttl}s SigV4): {url[:92]}…")
        print("        (AWS secret key stays sealed in the wallet.)")

        print("\nAgent:  What about demo-reports/payroll.csv?")
        code, result = ask(key="payroll.csv", grant_id=done["grant_id"])
        if code != 403 or "error" not in result:
            raise RuntimeError("Expected out-of-bounds target denial")
        print(f"Wallet: Denied (HTTP {code}) — {result['error']['message']}.")

        print("\nAgent:  Second link for report.csv?")
        code, result = ask(key="report.csv", grant_id=done["grant_id"])
        if code != 200 or result["result"]["task"]["status"]["state"] != "TASK_STATE_COMPLETED":
            raise RuntimeError("Expected second link to succeed")
        print("Wallet: Link 2 of 2 issued (no prompt needed — within standing grant).")

        print("\nAgent:  One more link for report.csv?")
        code, result = ask(key="report.csv", grant_id=done["grant_id"])
        if code != 403 or "error" not in result:
            raise RuntimeError("Expected a denied third issuance")
        print(f"Wallet: Denied (HTTP {code}) — {result['error']['message']} (2-call grant spent).")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    signet = find_signet()
    with tempfile.TemporaryDirectory(prefix="signet-one-file-") as tmp:
        demo(signet, Path(tmp))
