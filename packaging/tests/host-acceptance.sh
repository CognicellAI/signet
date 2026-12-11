#!/bin/sh
# Local disposable acceptance. Requires cargo, Caddy, Python httpx/cryptography.
set -eu
cd "$(dirname "$0")/../.."
command -v "${CADDY:-caddy}" >/dev/null
cargo build --locked --bin signet --example sdk_fixture
PYTHONPATH="$PWD/sdk/python/src:$PWD/sdk/python/examples${PYTHONPATH:+:$PYTHONPATH}" python3 packaging/tests/caddy-smoke.py
# Exercises source/destination active and revoked grants, signed invocations,
# service move and portable rename in the wallet integration harness.
cargo test --locked --test wallet portability_service_move_and_portable_domain_rename -- --exact
