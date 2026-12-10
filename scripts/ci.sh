#!/bin/sh
# What CI runs without Docker: the ci-fast `check` job, then coverage and the
# dependency audits of ci-full. Needs the environment from the README
# (DATABASE_URL and the APP_* variables) and a running PostgreSQL.
set -eu
export SQLX_OFFLINE=true
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -p server -- migrate
sqlx migrate run --ignore-missing --source modules/_template/migrations
cargo sqlx prepare --workspace --check
out=$(mktemp)
trap 'rm -f "$out"' EXIT
cargo run --locked -p server -- openapi > "$out"
diff -u openapi.json "$out"
scripts/coverage.sh
cargo deny check
cargo audit
cargo vet --locked
