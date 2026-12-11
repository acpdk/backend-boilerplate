#!/bin/sh
# Checks the public API of the kernel and the core modules against BASELINE
# (default origin/main). A breaking change fails until the workspace version
# in Cargo.toml says so (0.x: the minor number), with its note in CHANGELOG.md.
# The crates are publish = false, which --workspace skips, so they are named;
# a new module joins the list once it exists on the baseline.
set -eu
cd "$(dirname "$0")/.."
export SQLX_OFFLINE=true
# Compare with where the change left the baseline, not with what landed there since.
baseline=$(git merge-base "${BASELINE:-origin/main}" HEAD)
exec cargo semver-checks --baseline-rev "$baseline" \
    -p kernel -p identity -p tenancy -p mail -p billing -p privacy -p audit -p push
