#!/bin/sh
# Workspace tests with line coverage. Fails below the floor, which sits just
# under today's figure (82% of lines) and rises as tests are added.
set -eu
exec cargo llvm-cov --workspace --locked --summary-only --fail-under-lines "${COVERAGE_MIN_LINES:-80}"
