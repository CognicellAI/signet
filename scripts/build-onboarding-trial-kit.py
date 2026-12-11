#!/usr/bin/env python3
"""Build a reproducible independent-author kit from committed docs and supplied binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile

DOCS = (
    "packs/README.md",
    "docs/operations/onboarding-trial.md",
    "skills/pack-authoring/SKILL.md",
    "scripts/sanitize-openapi.py",
)


def git(*args):
    return subprocess.check_output(["git", *args])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--commit",
        required=True,
        help="Full commit hash identifying the published documentation",
    )
    parser.add_argument(
        "--signet", required=True, type=Path, help="Release signet binary"
    )
    parser.add_argument(
        "--importer", required=True, type=Path, help="Release signet-import binary"
    )
    parser.add_argument(
        "--release", required=True, help="Release identifier for both supplied binaries"
    )
    parser.add_argument("--platform", required=True, help="Binary OS and architecture")
    parser.add_argument("--out", required=True, type=Path, help="Output ZIP file")
    parser.add_argument(
        "--steward-protocol",
        type=Path,
        help="Include this separately checksummed local trial protocol as a steward supplement",
    )
    args = parser.parse_args()
    commit = git("rev-parse", "--verify", f"{args.commit}^{{commit}}").decode().strip()
    if args.commit != commit:
        parser.error("--commit must be the full resolved commit hash")
    files = {name: git("show", f"{commit}:{name}") for name in DOCS}
    protocol = files["docs/operations/onboarding-trial.md"]
    if args.steward_protocol:
        protocol = args.steward_protocol.read_bytes()
        files["trial/steward-protocol.md"] = protocol
    marker = b"### Stage-timing template"
    if marker in protocol:
        files["trial/timing-template.md"] = (
            protocol.split(marker, 1)[1]
            .split(b"~~~markdown\n", 1)[1]
            .split(b"~~~", 1)[0]
        )
    for name, path in [
        ("bin/signet", args.signet),
        ("bin/signet-import", args.importer),
    ]:
        if not path.is_file():
            parser.error(f"{path} is not a binary file")
        files[name] = path.read_bytes()
    files["README.txt"] = (
        f"Signet independent-author trial kit\nDocumentation commit: {commit}\n"
        f"Binary release: {args.release}\nPlatform: {args.platform}\n"
        "Check SHA256SUMS before use. Binaries are supplied by the steward; their hashes do not prove their source.\n"
        "From the extracted kit directory, run: shasum -a 256 -c SHA256SUMS (or sha256sum -c SHA256SUMS).\n"
        'Set PATH="$PWD/bin:$PATH" and run mkdir -p tests/fixtures/packs before starting.\n'
        "Use this directory wherever the guide says repository root. The binaries are already built.\n"
        "Start with docs/operations/onboarding-trial.md and skills/pack-authoring/SKILL.md.\n"
        "Do not access the repository or issue history during the trial. Record questions without contacting a maintainer.\n"
        "The sanitizer script is provided for published Swagger specifications.\n"
        + (
            "The separately checksummed trial/steward-protocol.md contains this trial's forms.\n"
            if args.steward_protocol
            else ""
        )
    ).encode()
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(files.items())
    ).encode()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(
        args.out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (
                0o100755 if name.startswith("bin/") else 0o100644
            ) << 16
            archive.writestr(info, data)
    print(
        json.dumps(
            {
                "commit": commit,
                "release": args.release,
                "platform": args.platform,
                "archive_sha256": hashlib.sha256(args.out.read_bytes()).hexdigest(),
                "output": str(args.out),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
