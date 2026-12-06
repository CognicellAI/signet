"""Pair an existing did:webvh agent with a local wallet and optionally grant an S3 read."""

import argparse
import base64
import http.client
import json
from pathlib import Path
import sys
import time


def tell(message):
    print(message, file=sys.stderr, flush=True)


def ask(message):
    print(message, end=" ", file=sys.stderr, flush=True)
    return input().strip()


class Owner:
    def __init__(self, wallet_dir, port):
        self.token = (wallet_dir / "owner.token").read_text().strip()
        self.port = port

    def request(self, path, body=None):
        # A fixed loopback connection keeps the owner bearer out of proxies and redirects.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request("GET" if body is None else "POST", "/api/v1/" + path,
                         None if body is None else json.dumps(body),
                         {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status >= 300:
                raise ValueError(f"Owner API {path} returned HTTP {response.status}.")
            return json.load(response)
        finally:
            conn.close()


def pair(owner, did, wallet):
    for agent in owner.request("agents")["agents"]:
        if agent["did"] == did:
            if agent["deactivated"]:
                raise ValueError("The wallet lists this DID as deactivated.")
            tell("This wallet already knows the agent.")
            return

    nonce = owner.request("agents/challenges", {"did": did})["challenge"]
    tell("Send these values to the agent’s signing host over your trusted channel:")
    tell(json.dumps({"agent_did": did, "wallet_did": wallet, "challenge": nonce}, indent=2))
    tell("The wallet challenge lasts five minutes. Save the host’s signed reply locally.")
    path = Path(ask("Path to the proof file (AGS JSON or compact JWS):")).expanduser()
    if not path.is_file() or path.stat().st_size > 16384:
        raise ValueError("Choose a proof file of at most 16 KiB.")
    proof = path.read_text(encoding="utf-8").strip()
    if proof.startswith("{"):
        proof = json.loads(proof).get("proof")
    try:
        _, payload, _ = proof.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        matches = (claims["iss"], claims["aud"], claims["nonce"]) == (did, wallet, nonce)
    except (AttributeError, KeyError, TypeError, ValueError):
        matches = False
    if not matches:
        raise ValueError("The proof must answer this challenge for this agent and wallet.")
    # The wallet verifies the signature and published DID history before pinning the agent.
    try:
        enrolled = owner.request("agents/enroll", {"proof": proof})
    except ValueError as exc:
        raise ValueError(f"{exc} Check DID history reachability and retry with a fresh proof.") from exc
    if enrolled["did"] != did or enrolled["deactivated"]:
        raise ValueError("The wallet did not confirm the requested agent.")
    tell("Agent paired. You can delete the proof file.")


def connect(owner, did, s3_read):
    if not did.startswith("did:webvh:") or not did.isprintable():
        raise ValueError("Supply the agent’s did:webvh from its owner or trusted Agent Card.")
    wallet = owner.request("wallet")["wallet_did"]
    tell(f"Wallet {wallet}\nAgent  {did}")
    if s3_read:
        handle, bucket, key = s3_read
        op = "s3.object.get.v1"
        accounts = owner.request("accounts")["accounts"]
        if not any(a["handle"] == handle and op in a["operations"] for a in accounts):
            raise ValueError(f"Connect an S3 account with handle {handle!r} to this wallet first.")
    pair(owner, did, wallet)
    if not s3_read:
        return

    scope = {"agent": did, "credential": handle, "op": op, "target": {"bucket": bucket, "key": key}}
    now = int(time.time())
    for grant in owner.request("grants")["grants"]:
        if grant["revoked"] or grant["expires"] <= now or grant["allowance_remaining"] <= 0:
            continue
        if any(grant[k] != v for k, v in scope.items()):
            continue
        if (grant["expires"] > now + 3600 or grant["allowance_remaining"] > 5
                or grant["step_up"] or grant["daily_limit"] is not None):
            raise ValueError(f"Existing grant {grant['id']} covers this object with different limits. "
                             "Review it in the wallet before proceeding.")
        tell(f"Using the existing grant. {grant['allowance_remaining']} calls remain until "
             f"{grant['expires_utc']}.")
        print(grant["id"])
        return
    tell(f"Give {did} access through account {handle!r} to read bucket {bucket!r}, key {key!r}?")
    tell("Up to five URL issuances over the next hour, without per-call approval.")
    if ask("Type grant to approve:") != "grant":
        raise ValueError("Grant declined.")
    result = owner.request("grants", {**scope, "expires": int(time.time()) + 3600,
                                      "limit": 5, "step_up": False})
    tell("Grant approved.")
    print(result["grant_id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("did", help="existing agent DID confirmed through a trusted channel")
    parser.add_argument("--wallet-dir", required=True, type=Path, help="directory of the running wallet")
    parser.add_argument("--owner-port", type=int, default=8091, help="local Owner Control API port")
    parser.add_argument("--s3-read", nargs=3, metavar=("ACCOUNT", "BUCKET", "KEY"),
                        help="offer a grant for one object on a connected account")
    args = parser.parse_args()
    try:
        connect(Owner(args.wallet_dir, args.owner_port), args.did, args.s3_read)
    except (ValueError, OSError, EOFError, http.client.HTTPException, KeyboardInterrupt) as exc:
        parser.exit(1, f"Setup stopped. {exc}\n")


if __name__ == "__main__":
    main()
