#!/usr/bin/env python3
"""Check a public Signet wallet from a second machine using a paired agent."""

import argparse
import asyncio

import httpx
from signet_client import RpcError

from field_call import add_peer_arguments, peer_client, public_card


async def check(args):
    async with httpx.AsyncClient(timeout=15, trust_env=False) as http:
        try:
            await public_card(http, args.endpoint)
        except (ValueError, httpx.HTTPError) as error:
            print(f"FAIL public HTTPS Agent Card: {error}")
            return 1
        print("PASS public HTTPS Agent Card is reachable")

        client, _ = peer_client(args, http)
        try:
            history = await client.verify_peer()
        except (OSError, ValueError, RuntimeError) as error:
            print(f"FAIL core peer verification: {error}")
            print("UNVERIFIED DID history, card signature, and endpoint binding")
            return 1
        print("PASS DID history is verified and active")
        print("PASS public Agent Card signature is valid")
        print("PASS public Agent Card and DID document bind the requested A2A endpoint")

        try:
            operations = await client.discover(history)
        except (ValueError, KeyError, OSError, RuntimeError, httpx.HTTPError, RpcError) as error:
            print(f"FAIL signed GetExtendedAgentCard: {error}")
            return 1
        print(f"PASS signed GetExtendedAgentCard ({len(operations)} discoverable operations)")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_peer_arguments(parser)
    raise SystemExit(asyncio.run(check(parser.parse_args())))


if __name__ == "__main__":
    main()
