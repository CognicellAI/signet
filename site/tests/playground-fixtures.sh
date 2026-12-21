#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
python3 scripts/verify-cartridges.py
python3 -m unittest discover -s tests -p test_verify_cartridges.py
