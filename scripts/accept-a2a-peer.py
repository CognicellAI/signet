"""Verify an operator-prepared A2A peer agent's signed S3 call over its public A2A interface."""

import argparse
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(opener, url, headers, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, body, headers)
    with opener.open(req, timeout=100) as response:
        data = response.read(1_048_577)
    if len(data) > 1_048_576:
        raise ValueError("acceptance response exceeds 1 MiB")
    return data


def response_texts(result):
    task = result.get("task", result)
    messages = [result.get("message", {}), task.get("status", {}).get("message", {})]
    artifacts = task.get("artifacts", [])
    for output in [*artifacts, *messages]:
        if output.get("role") in ("ROLE_USER", "user"):
            continue
        chunks = []
        for part in output.get("parts", []):
            if isinstance(part.get("text"), str):
                chunks.append(part["text"])
            elif chunks:
                yield "".join(chunks)
                chunks = []
        if chunks:
            yield "".join(chunks)


def check(args):
    opener = urllib.request.build_opener(NoRedirect())
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " + os.environ["SIGNET_A2A_BEARER"],
        "A2A-Version": "1.0",
    }
    agent = urllib.parse.urlsplit(args.agent_url)
    schemes = ("https", "http") if args.gateway_port is not None else ("https",)
    if (
        agent.scheme not in schemes
        or not agent.hostname
        or agent.username is not None
        or agent.query
        or agent.fragment
    ):
        raise ValueError("invalid agent URL")
    rpc_url, rpc_opener = args.agent_url, opener
    if args.gateway_port is not None:
        if not 1 <= args.gateway_port <= 65535:
            raise ValueError("invalid loopback gateway port")
        rpc_url = f"http://127.0.0.1:{args.gateway_port}{agent.path}"
        headers["Host"] = agent.netloc
        rpc_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    expected = urllib.parse.urlsplit(args.object_url)
    if (
        expected.username
        or expected.query
        or expected.fragment
        or not (
            expected.scheme == "https"
            or expected.scheme == "http"
            and expected.hostname in ("127.0.0.1", "localhost", "::1")
        )
    ):
        raise ValueError(
            "supply the expected HTTPS or local test object URL without a query"
        )

    def rpc(method, params):
        data = json.loads(
            request(
                rpc_opener,
                rpc_url,
                headers,
                {
                    "jsonrpc": "2.0",
                    "method": method,
                    "id": str(uuid.uuid4()),
                    "params": params,
                },
            )
        )
        if "result" not in data:
            raise RuntimeError("A2A method failed")
        return data["result"]

    prompt = f"Use the S3 object GET tool once with these exact arguments: {json.dumps({'bucket': args.bucket, 'key': args.key})}. Return the URL to the requesting host."
    prompt += " If the tool fails, quote its error message."
    result = rpc(
        "SendMessage",
        {
            "message": {
                "messageId": str(uuid.uuid4()),
                "role": "ROLE_USER",
                "parts": [{"text": prompt}],
            }
        },
    )
    task = result.get("task", result)
    deadline = time.monotonic() + 100
    while task.get("status", {}).get("state") in (
        "TASK_STATE_SUBMITTED",
        "TASK_STATE_WORKING",
    ):
        if time.monotonic() >= deadline:
            raise RuntimeError("A2A task is still running")
        time.sleep(1)
        result = rpc("GetTask", {"id": task["id"]})
        task = result.get("task", result)
    if args.expect_wallet_denial:
        output = " ".join(response_texts(result)).casefold()
        if "x-amz-signature=" in output or "wallet declined the request" not in output:
            raise RuntimeError("agent did not return the expected wallet denial")
        print("Agent reported a wallet denial and returned no signed URL. Check gateway signer and wallet receipts.")
        return
    for text in response_texts(result):
        for candidate in re.findall(r'https?://[^\s"<>]+', text):
            candidate = candidate.rstrip(").,]\\")
            target = urllib.parse.urlsplit(candidate)
            if (target.scheme, target.netloc, target.path) != (
                expected.scheme,
                expected.netloc,
                expected.path,
            ):
                continue
            query = urllib.parse.parse_qs(target.query)
            if (
                "X-Amz-Signature" not in query
                or not 1 <= int(query["X-Amz-Expires"][0]) <= 60
            ):
                continue
            obj = request(opener, candidate, {})
            if hashlib.sha256(obj).hexdigest() == args.sha256:
                print(
                    "PASS: governed agent call returned a bounded capability and the expected object bytes"
                )
                return
    raise RuntimeError(
        "agent did not return a verifiable capability for the expected object"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--gateway-port", type=int,
        help="Use a local port-forward to the dev gateway with the agent Host header",
    )
    p.add_argument(
        "--expect-wallet-denial", action="store_true",
        help="Check the fresh agent reply after owner revocation",
    )
    for name in ["agent-url", "object-url", "bucket", "key", "sha256"]:
        p.add_argument("--" + name, required=True)
    try:
        check(p.parse_args())
    except (urllib.error.URLError, KeyError, ValueError, RuntimeError) as error:
        # urllib exceptions and upstream JSON may contain a bearer URL.
        raise SystemExit(f"Acceptance failed ({type(error).__name__})") from None
