"""Contract test against a delegated HTTP signer and a fresh live Signet wallet."""
import argparse
import base64
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol import RemoteError, api, discover, encode, nonce, sign
from run import Demo, REPO, port


def rejected(fn):
    try:
        fn()
    except RemoteError as error:
        assert error.code == 400
    else:
        raise AssertionError("wallet accepted an invalid Connect request")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-config", required=True)
    parser.add_argument("--binary", default=REPO / "target/debug/signet-core")
    args = parser.parse_args()
    args.overview_port, args.port, args.wallet_port, args.week_seconds = port(), port(), port(), 604800
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="finbrief-signer-test-") as tmp:
        root = Path(tmp)
        demo = Demo(args, root)
        try:
            demo.start()
            app = json.loads((root / "app.json").read_text())
            owner = json.loads((root / "wallet.json").read_text())["accounts"]["alice"]
            wallet = app["accounts"]["alice"]["did"]
            token = Path(owner["token_file"]).read_text().strip()
            url = owner["owner"] + "/api/v1/"
            raw = encode({"wallet_did": wallet, "app_origin": demo.app, "account_label": "alice@acme.com",
                          "account_id_hash": hashlib.sha256(b"acct-alice").hexdigest(), "challenge": nonce(),
                          "callback_url": demo.app + "/connect/callback"})
            # sign() calls the configured delegated HTTP signing endpoint with a workload credential.
            proof = sign(app, wallet, raw)
            header, claims = [json.loads(base64.urlsafe_b64decode(part + "===")) for part in proof.split(".")[:2]]
            assert header["typ"] in ("request-proof+jwt", "ags-request-proof+jwt") and claims["purpose"] == "peer-onboarding"
            packet = {"proof_jws": proof, "payload_json": raw.decode()}
            inspect = lambda p: api(url + "connect/inspect", p, token)
            confirm = lambda p: api(url + "connect/confirm", p, token)
            rejected(lambda: inspect({**packet, "payload_json": raw.decode() + " "}))
            assert inspect(packet) == inspect(packet)
            assert inspect(packet)["agent_did"] == app["agent_did"]
            returned = confirm(packet)["connect_proof"]
            verified = discover(app, "alice", returned)["claims"]
            assert verified["aud"] == app["agent_did"] and verified["challenge"] == json.loads(raw)["challenge"]
            rejected(lambda: confirm(packet))
            rejected(lambda: confirm({**packet, "proof_jws": sign(app, wallet, raw)}))
            assert api(url + "grants", token=token)["grants"] == []
            print("PASS: delegated HTTP Connect, exact bytes, wallet callback, replay, zero grants.")
        finally:
            demo.close()


if __name__ == "__main__":
    main()
