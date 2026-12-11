#!/usr/bin/env python3
"""Reject owner-plane token and URL references in platform adapter sources."""

from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1] / "bridge/signet-bridge/src/signet_bridge"
forbidden = ("owner.token", "Authorization: Bearer", ":8091")
failed = False
for name in ("slack.py", "discord.py", "telegram.py"):
    text = (root / name).read_text()
    for marker in forbidden:
        if marker in text:
            print(
                f"{name}: forbidden owner-plane reference {marker!r}", file=sys.stderr
            )
            failed = True
if failed:
    raise SystemExit(1)
print("Platform adapter owner-plane hygiene check passed")
