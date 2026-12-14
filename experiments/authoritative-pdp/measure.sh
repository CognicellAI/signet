#!/bin/sh
# macOS: time -l reports maximum RSS in bytes.
set -eu
cd "$(dirname "$0")"
cargo build --locked --release
target/release/cedar --verify
wc -c target/release/baseline target/release/cedar
for run in 1 2 3 4 5; do
    for engine in baseline cedar; do
        echo "$run $engine"
        result=$(/usr/bin/time -l "target/release/$engine" 2>&1)
        printf '%s\n' "$result" | grep -E '^n=|maximum resident set size'
    done
done
