#!/bin/sh
# Runs every fuzz target for FUZZ_SECONDS (default 60) each, starting from the
# seeds in fuzz/seeds. Needs a nightly toolchain and cargo-fuzz; a crash leaves
# its input in fuzz/artifacts and fails the script.
set -eu
cd "$(dirname "$0")/../fuzz"
export SQLX_OFFLINE=true SQLX_OFFLINE_DIR="$PWD/../.sqlx"
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
for target in $(cargo "+$toolchain" fuzz list); do
    mkdir -p "corpus/$target"
    set -- "corpus/$target"
    if [ -d "seeds/$target" ]; then set -- "$@" "seeds/$target"; fi
    cargo "+$toolchain" fuzz run --release "$target" "$@" -- -max_total_time="${FUZZ_SECONDS:-60}"
done
