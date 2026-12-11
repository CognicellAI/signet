"""Give a disposable local agent one signed download link. Requires Python 3."""
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SIGNET = Path.home() / ".local/bin/signet"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def demo(root):
    wallet, agent, password = root / "wallet", root / "agent", root / "pass"
    password.touch(mode=0o600)
    password.write_text(secrets.token_urlsafe(32))

    def cli(directory, *args, data=None):
        return subprocess.check_output([str(SIGNET), "--dir", str(directory),
            "--passphrase-file", str(password), *args], input=data).decode().strip()

    public = f"127.0.0.1:{port()}"
    owner = f"127.0.0.1:{port()}"
    endpoint = f"http://{public}/a2a"
    did = cli(wallet, "init", "--address", "https://demo-wallet.example", "--service-url", endpoint)
    caller = cli(agent, "init", "--address", "https://demo-agent.example")
    (root / cli(agent, "history-name", caller)).write_bytes((agent / "did.jsonl").read_bytes())

    def post(url, raw, headers):
        req = urllib.request.Request(url, raw, {"Content-Type": "application/json", **headers})
        try:
            with HTTP.open(req, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)

    def admin(path, value):
        status, result = post(f"http://{owner}/api/v1/" + path, json.dumps(value).encode(),
            {"Authorization": "Bearer " + (wallet / "owner.token").read_text().strip()})
        if status != 200 and status != 201:
            raise RuntimeError(f"Wallet owner API returned HTTP {status}")
        return result

    def ask(**options):
        rid = secrets.token_urlsafe(18)
        data = dict(action="invoke", wallet_did=did, request_id=rid, op="s3.presign.get.v1",
                    args={"bucket": "demo-reports", "key": "report.csv"}, **options)
        raw = json.dumps({"jsonrpc": "2.0", "id": rid, "method": "SendMessage", "params":
            {"message": {"role": "ROLE_USER", "messageId": rid, "parts": [{"data": data}]}}}).encode()
        return post(endpoint, raw, {"Authorization": "Bearer " + cli(agent, "sign-request", "--wallet", did, data=raw),
                                    "A2A-Version": "1.0"})

    proc = subprocess.Popen([str(SIGNET), "--dir", str(wallet), "--passphrase-file", str(password),
        "serve", "--listen", public, "--owner", owner, "--public-url", f"http://{public}",
        "--history-dir", str(root)], stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Demo wallet exited")
            try:
                with HTTP.open(f"http://{public}/.well-known/agent-card.json", timeout=1):
                    break
            except (OSError, urllib.error.URLError):
                time.sleep(.1)
        else:
            raise RuntimeError("Demo wallet did not start")
        envelope = json.loads(cli(agent, "sign-connect", "--wallet", did, "--app-origin", "https://demo-agent.example",
            "--account-label", "Report demo", "--challenge", secrets.token_urlsafe(32),
            "--callback-url", "https://demo-agent.example/callback"))
        admin("connect/confirm", envelope)
        admin("accounts", {"handle": "demo-s3", "credential": {"type": "s3", "region": "us-east-1",
            "endpoint": "https://s3.amazonaws.com", "access_key": "demo", "secret_key": "demo-only"}})
        code, result = ask(jit_grant={"reason": "Download report.csv", "requested_limit": 2, "requested_ttl_secs": 300})
        task = result["result"]["task"]
        if code != 200 or task["status"]["state"] != "TASK_STATE_AUTH_REQUIRED":
            raise RuntimeError("Expected a paused request")
        print("Agent: May I create two download links for report.csv?\nWallet: Waiting for your approval.")
        if input("Allow ONE link? [y/N] ").strip().lower() not in ("y", "yes"):
            admin("tasks/" + task["id"] + "/deny", {})
            print("Owner declined. No link issued.")
            return
        done = admin("tasks/" + task["id"] + "/approve", {"credential_handle": "demo-s3", "limit_calls": 1})
        if done["state"] != "TASK_STATE_COMPLETED":
            raise RuntimeError("Expected the approved task to complete")
        print("Wallet: First link issued.")
        code, result = ask(grant_id=done["grant_id"])
        if code != 403 or "error" not in result:
            raise RuntimeError("Expected a denied second issuance")
        print("Agent: One more for the same file?\nWallet: Denied (HTTP 403). Your one-call grant is spent.")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


if __name__ == "__main__":
    if not SIGNET.is_file():
        sys.exit("Install Signet with the manual quickstart first.")
    with tempfile.TemporaryDirectory(prefix="signet-one-file-") as tmp:
        demo(Path(tmp))
