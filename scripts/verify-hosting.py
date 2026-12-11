#!/usr/bin/env python3
"""Verify fetched discovery against the local root-domain wallet history."""

import json
import subprocess
import sys
from pathlib import Path


def main(local_path: str, fetched_path: str, card_path: str, host: str) -> None:
    local = Path(local_path).read_bytes()
    if local != Path(fetched_path).read_bytes():
        raise ValueError("Public DID history differs from the local wallet history")
    history = local.decode("utf-8")
    entries = [json.loads(line) for line in history.splitlines() if line.strip()]
    did = entries[-1]["state"]["id"]
    evidence = json.dumps(
        {"history": history, "card": json.loads(Path(card_path).read_bytes())}
    ).encode()
    if len(evidence) > 1024 * 1024:
        raise ValueError("Discovery evidence exceeds verifier input limit")
    result = subprocess.run(
        [
            "signet",
            "--dir",
            str(Path(local_path).parent),
            "verify-wallet",
            "--wallet",
            did,
        ],
        input=evidence,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    if json.loads(result.stdout)["endpoint"] != f"https://{host}/a2a":
        raise ValueError(
            "Verified A2A endpoint does not match the requested public host"
        )


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (
        ValueError,
        OSError,
        KeyError,
        IndexError,
        TypeError,
        subprocess.CalledProcessError,
    ) as error:
        print(
            f"Public wallet verification failed: {type(error).__name__}",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
