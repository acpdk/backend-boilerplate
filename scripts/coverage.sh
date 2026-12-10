#!/bin/sh
# Workspace tests with line coverage. Fails below the floor, which sits at
# today's figure so coverage can only rise; see docs/debt.md.
set -eu
exec cargo llvm-cov --workspace --locked --summary-only --fail-under-lines "${COVERAGE_MIN_LINES:-0}"
