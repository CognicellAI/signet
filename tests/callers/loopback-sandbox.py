#!/usr/bin/env python3
"""macOS test launcher: only the fixture's TCP address/port may be contacted."""

import json
import ipaddress
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

args = sys.argv[1:]
if "--config" in args:
    config = json.loads(Path(args[args.index("--config") + 1]).read_text())
    endpoint = urlsplit(config["wallet_endpoint"])
else:
    endpoint = urlsplit(args[args.index("--endpoint") + 1])
if (
    endpoint.scheme != "http"
    or not ipaddress.ip_address(endpoint.hostname).is_loopback
    or not endpoint.port
):
    raise SystemExit("Expected a numeric HTTP loopback fixture endpoint")
binary = os.environ.get(
    "SIGNET_BRIDGE_UNDER_TEST",
    str(Path(__file__).resolve().parents[2] / "target/debug/signet-mcp-bridge"),
)
profile = f'(version 1) (allow default) (deny network*) (allow network-outbound (remote tcp "localhost:{endpoint.port}"))'
os.execv("/usr/bin/sandbox-exec", ["sandbox-exec", "-p", profile, binary, *args])
