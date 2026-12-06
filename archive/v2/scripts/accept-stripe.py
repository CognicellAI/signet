"""Live Stripe Test Mode acceptance test for `stripe.refund.create.v1`.

Requires `STRIPE_TEST_SECRET_KEY` (`sk_test_...`) in the environment.
Creates a disposable $60.00 test charge using Stripe's `tok_visa` test token, starts a
local headless Signet wallet + Bob's standalone P-256 `did:webvh` signer, and verifies:
  1. Auto-approved $18.50 refund (`<= $25.00` threshold) succeeds in 1 round-trip with `re_...`,
  2. Prompt-injected $5,000.00 refund (`> $50.00` ceiling) is blocked before calling Stripe,
  3. Step-up $30.00 refund (`> $25.00` threshold, `<= $50.00` ceiling) returns 202 Pending,
     executes upon owner `POST /api/v1/attempts/{id}/approve`, and returns the real Stripe
     refund receipt on signed resume,
  4. Revoking the grant blocks subsequent calls immediately.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stripe_post(api_key: str, path: str, form: dict[str, str]) -> dict:
    req = urllib.request.Request(
        f"https://api.stripe.com{path}",
        data=urllib.parse.urlencode(form).encode(),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "signet-accept-stripe",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def run(binary_path: str):
    sk = os.environ.get("STRIPE_TEST_SECRET_KEY", "").strip()
    if not sk.startswith("sk_test_"):
        raise SystemExit("Set STRIPE_TEST_SECRET_KEY=sk_test_... to run live Stripe Test Mode acceptance.")

    charge = stripe_post(
        sk,
        "/v1/charges",
        {"amount": "6000", "currency": "usd", "source": "tok_visa", "description": "Signet acceptance fixture"},
    )
    charge_id = charge["id"]

    with tempfile.TemporaryDirectory(prefix="signet-stripe-") as tmp:
        root = Path(tmp)
        pw = root / "pass"
        pw.write_text(secrets.token_urlsafe(36))
        pw.chmod(0o600)
        binary = str(Path(binary_path).resolve())

        def cli(who: str, *cmd: str, stdin: str = "") -> str:
            return subprocess.check_output(
                [binary, "--dir", str(root / who), "--passphrase-file", str(pw), *cmd],
                input=stdin,
                text=True,
            ).strip()

        wallet = cli("wallet", "init", "--address", "https://wallet.example.com/stripe")
        agent = cli("bob", "init", "--address", "https://bob.example.com/support", "--p256")
        mirror = root / "histories"
        mirror.mkdir()
        shutil.copy(
            root / "bob" / "did.jsonl",
            mirror / (hashlib.sha256(agent.encode()).hexdigest() + ".jsonl"),
        )

        pub_port, own_port = free_port(), free_port()
        proc = subprocess.Popen(
            [
                binary,
                "--dir",
                str(root / "wallet"),
                "--passphrase-file",
                str(pw),
                "serve",
                "--history-dir",
                str(mirror),
                "--listen",
                f"127.0.0.1:{pub_port}",
                "--owner",
                f"127.0.0.1:{own_port}",
                "--step-up-wait-ms",
                "400",
            ]
        )
        try:
            owner_headers = {"Content-Type": "application/json"}

            def owner_api(method: str, path: str, payload=None):
                data = json.dumps(payload).encode() if payload is not None else None
                req = urllib.request.Request(
                    f"http://127.0.0.1:{own_port}/api/v1/{path.lstrip('/')}",
                    data,
                    owner_headers,
                    method=method,
                )
                with urllib.request.urlopen(req, timeout=15) as r:
                    return json.loads(r.read().decode())

            for _ in range(150):
                tok = root / "wallet" / "owner.token"
                if tok.exists():
                    owner_headers["Authorization"] = "Bearer " + tok.read_text().strip()
                    try:
                        owner_api("GET", "wallet")
                        break
                    except OSError:
                        pass
                time.sleep(0.1)

            ch = owner_api("POST", "agents/challenges", {"did": agent})["challenge"]
            proof = cli("bob", "enroll-proof", "--wallet", wallet, "--challenge", ch)
            owner_api("POST", "agents/enroll", {"proof": proof})
            owner_api(
                "POST",
                "accounts",
                {"handle": "stripe", "credential": {"type": "stripe", "api_key": sk}},
            )
            grant = owner_api(
                "POST",
                "grants",
                {
                    "agent": agent,
                    "credential": "stripe",
                    "op": "stripe.refund.create.v1",
                    "target": {
                        "max_amount_cents": 5000,
                        "currency": "usd",
                        "step_up_above_cents": 2500,
                    },
                    "expires": int(time.time()) + 600,
                    "limit": 3,
                    "step_up": False,
                    "approval_ttl": 600,
                },
            )["grant_id"]

            def invoke(args_obj: dict):
                jws = cli(
                    "bob",
                    "sign",
                    "--wallet",
                    wallet,
                    "--grant",
                    grant,
                    "--op",
                    "stripe.refund.create.v1",
                    stdin=json.dumps(args_obj),
                )
                req = urllib.request.Request(
                    f"http://127.0.0.1:{pub_port}/v1/invoke",
                    data=json.dumps({"op": "stripe.refund.create.v1", "args": args_obj}).encode(),
                    headers={"Content-Type": "application/json", "Signet-Intent": jws},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=15) as r:
                        return r.status, json.loads(r.read().decode())
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read().decode())

            # 1. Auto $18.50 refund
            code, body = invoke({"charge": charge_id, "amount_cents": 1850, "currency": "usd"})
            assert code == 200 and body["result"]["refund_id"].startswith("re_")

            # 2. Prompt-injected $5,000.00 refund denied
            code, _ = invoke({"charge": charge_id, "amount_cents": 500_000, "currency": "usd"})
            assert code == 403

            # 3. Step-up $30.00 refund -> 202 Pending -> Approve -> Resume
            code, pending = invoke({"charge": charge_id, "amount_cents": 3000, "currency": "usd"})
            assert code == 202 and pending["status"] == "pending"
            attempt_id = pending["attempt_id"]
            approved = owner_api("POST", f"attempts/{attempt_id}/approve", {})
            assert approved["state"] == "executed"
            q_jws = cli("bob", "sign-attempt-query", "--wallet", wallet, "--attempt-id", attempt_id)
            req = urllib.request.Request(
                f"http://127.0.0.1:{pub_port}/v1/attempts/{attempt_id}/result",
                data=b"{}",
                headers={"Content-Type": "application/json", "Signet-Intent": q_jws},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                resumed = json.loads(r.read().decode())
                assert resumed["result"]["amount_cents"] == 3000

            # 4. Revoke blocks next call
            owner_api("POST", f"grants/{grant}/revoke", {})
            code, _ = invoke({"charge": charge_id, "amount_cents": 500, "currency": "usd"})
            assert code == 403

            print(
                "PASS: live Stripe Test Mode auto refund ($18.50), $5,000 ceiling block, $30 step-up approve+resume, and revocation"
            )
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", default="target/debug/signet-core")
    run(p.parse_args().binary)
