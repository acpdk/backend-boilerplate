#!/bin/sh
# Checks the public API of the kernel and the core modules against BASELINE
# (default origin/main). A breaking change fails until the workspace version
# in Cargo.toml says so (0.x: the minor number), with its note in CHANGELOG.md.
set -eu
cd "$(dirname "$0")/.."
export SQLX_OFFLINE=true
exec cargo semver-checks --baseline-rev "${BASELINE:-origin/main}" \
    -p kernel -p identity -p tenancy -p mail -p billing -p privacy -p audit -p push
