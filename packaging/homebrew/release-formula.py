#!/usr/bin/env python3
"""Produce the tap formula for a release tag from its verified source tarball."""

import argparse
import hashlib
import re
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("tag")
parser.add_argument("archive", type=Path)
parser.add_argument("out", type=Path)
args = parser.parse_args()
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-.][A-Za-z0-9.-]+)?", args.tag):
    parser.error("Expected a release tag such as v1.2.3")
template = (Path(__file__).parent / "Formula/signet.rb").read_text()
# Replace the source stanza, including any development pin comments.
stanza = re.compile(
    r'^  homepage "[^"]+"\n'
    r'(?P<pin>(?:  #.*\n)*  url "[^"]+"\n  version "[^"]+"\n  sha256 "[0-9a-f]{64}"\n)',
    re.MULTILINE,
)
match = stanza.search(template)
if match is None:
    parser.error("Expected a Homebrew source URL, version and checksum after homepage")
start, end = match.span("pin")
source = f"https://codeload.github.com/CognicellAI/signet/tar.gz/refs/tags/{args.tag}"
digest = hashlib.sha256(args.archive.read_bytes()).hexdigest()
args.out.write_text(
    template[:start]
    + f'  url "{source}"\n  version "{args.tag[1:]}"\n  sha256 "{digest}"\n'
    + template[end:]
)
