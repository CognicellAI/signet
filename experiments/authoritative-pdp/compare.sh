#!/bin/sh
# Run on an otherwise idle Mac. Keep one fresh process per workload.
set -eu
cd "$(dirname "$0")"
cargo build --locked --release --bin cedar
cd ../..
cargo build --locked --release --features pdp-bench --example pdp-purchase
cargo build --locked --release --bin signet
driver=target/release/examples/pdp-purchase
isolated=experiments/authoritative-pdp/target/release/cedar
uname -sm
sw_vers
rustc --version
wc -c "$isolated" "$driver" target/release/signet
shasum -a 256 "$isolated" "$driver" target/release/signet
for round in 1 2 3 4 5; do
    case "$round" in
        1|3|5) modes="prototype production" ;;
        *) modes="production prototype" ;;
    esac
    for mode in isolated startup $modes; do
        echo "$round $mode"
        if [ "$mode" = isolated ]; then
            output=$(/usr/bin/time -l "$isolated" 2>&1)
        else
            output=$(/usr/bin/time -l "$driver" "$mode" 2>&1)
        fi
        printf '%s\n' "$output" | grep -E '^n=|maximum resident set size'
    done
done
