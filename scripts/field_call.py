#!/usr/bin/env python3
"""Run signed Signet field-guide calls without wallet-owner credentials."""

import argparse
import asyncio
import json
import sys
from dataclasses import asdict
from pathlib import Path

import httpx
from signet_client import (
    ConnectAttempt,
    DirectA2aTransport,
    RpcError,
    RustCliVerifier,
    SignetCliSigner,
    SignetClient,
)
from signet_client.transport import read_bounded


def add_peer_arguments(parser):
    parser.add_argument("--core", default="signet-core")
    parser.add_argument("--wallet", required=True, help="Trusted wallet DID")
    parser.add_argument("--endpoint", required=True, help="Wallet HTTPS /a2a URL")
    parser.add_argument("--agent", required=True, help="Calling agent DID")
    parser.add_argument("--agent-dir", required=True, type=Path)
    parser.add_argument("--agent-pass", required=True, type=Path)


def card_url(endpoint):
    try:
        url = httpx.URL(endpoint)
    except httpx.InvalidURL as error:
        raise ValueError("Invalid wallet URL") from error
    if (
        url.scheme != "https"
        or not url.host
        or url.userinfo
        or url.path != "/a2a"
        or url.query
        or url.fragment
    ):
        raise ValueError("Expected an HTTPS wallet origin followed by /a2a")
    return url.copy_with(path="/.well-known/agent-card.json")


def peer_client(args, http):
    signer = SignetCliSigner(args.agent, args.agent_dir, args.agent_pass, args.core)
    client = SignetClient(
        endpoint=args.endpoint,
        wallet_did=args.wallet,
        agent_did=args.agent,
        verifier=RustCliVerifier(args.core),
        transport=DirectA2aTransport(http, signer),
    )
    return client, signer


async def public_card(http, endpoint):
    async with http.stream("GET", card_url(endpoint), follow_redirects=False) as response:
        response.raise_for_status()
        return json.loads(await read_bounded(response, 64 * 1024))


async def run(args):
    async with httpx.AsyncClient(timeout=20, trust_env=False) as http:
        card_url(args.endpoint)
        client, signer = peer_client(args, http)
        history = await client.verify_peer()
        if args.command == "connect-start":
            attempt = ConnectAttempt(
                args.wallet, args.app_origin, args.account_label, args.callback_url, args.agent
            )
            return await attempt.signed_request(signer)
        if args.command == "connect-check":
            request = json.loads(args.request.read_text())
            payload = json.loads(request["payload_json"])
            confirmation = json.loads(args.confirmation.read_text())
            if payload["wallet_did"] != args.wallet:
                raise ValueError("Connect request names a different wallet")
            attempt = ConnectAttempt(
                args.wallet,
                payload["app_origin"],
                payload["account_label"],
                payload["callback_url"],
                args.agent,
                challenge=payload["challenge"],
            )
            card = await public_card(http, args.endpoint)
            verified = await attempt.verify_callback(
                client.verifier, history, card, confirmation["connect_proof"]
            )
            if verified["endpoint"] != args.endpoint:
                raise ValueError("Connect confirmation names a different endpoint")
            return {"endpoint": verified["endpoint"], "wallet_scid": verified["wallet_scid"]}
        if args.command == "discover":
            return await client.discover(history)
        if args.command == "invoke":
            task = await client.invoke(
                args.op,
                args.args,
                request_id=args.request_id,
                grant_id=args.grant_id,
                jit_grant=args.jit,
            )
        else:
            task = await client.get_task(args.task_id)
        if task.outcome_unknown:
            print(
                "Provider outcome unknown. Reconcile provider state before authorizing another attempt.",
                file=sys.stderr,
            )
        return {**asdict(task), "outcome_unknown": task.outcome_unknown}


def json_object(raw):
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise argparse.ArgumentTypeError("Expected a JSON object") from error
    if not isinstance(value, dict):
        raise argparse.ArgumentTypeError("Expected a JSON object")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_peer_arguments(parser)
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("connect-start")
    start.add_argument("--app-origin", required=True)
    start.add_argument("--account-label", required=True)
    start.add_argument("--callback-url", required=True)
    check = commands.add_parser("connect-check")
    check.add_argument("--request", type=Path, required=True)
    check.add_argument("--confirmation", type=Path, required=True)
    commands.add_parser("discover")
    invoke = commands.add_parser("invoke")
    invoke.add_argument("--op", required=True)
    invoke.add_argument("--args", required=True, type=json_object)
    invoke.add_argument("--request-id", required=True)
    bounds = invoke.add_mutually_exclusive_group(required=True)
    bounds.add_argument("--grant-id")
    bounds.add_argument("--jit", type=json_object)
    task = commands.add_parser("task")
    task.add_argument("task_id")
    args = parser.parse_args()
    try:
        result = asyncio.run(run(args))
    except RpcError as error:
        parser.exit(
            1,
            f"{error}. Check the owner timeline for the matching authorization decision.\n",
        )
    except (OSError, ValueError, KeyError, RuntimeError, httpx.HTTPError) as error:
        parser.exit(1, f"Field call failed: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
