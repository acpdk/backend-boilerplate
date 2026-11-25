#!/bin/sh
set -eu

base="${BASE_URL:-http://localhost:8080}"
budget_ms="${P99_BUDGET_MS:-10}"
duration="${LOAD_DURATION:-10s}"
connections="${LOAD_CONNECTIONS:-50}"
log="${SERVER_LOG:?path to the server log}"
email="load-$(date +%s)@example.com"
json='content-type: application/json'

binding=$(curl -fsS -D - -o /dev/null -X POST "$base/api/v1/auth/signup" -H "$json" \
  -d "{\"email\":\"$email\",\"password\":\"quiet violet harbor lamp\"}" \
  | sed -n 's/^[Ss]et-[Cc]ookie: __Host-signup=\([^;]*\).*/\1/p')
token=
for _ in $(seq 60); do
  token=$(grep -o 'verify-email#token=[A-Za-z0-9_-]*' "$log" | tail -1 | cut -d= -f2) && [ -n "$token" ] && break
  sleep 1
done
[ -n "$token" ] || { echo "verification link not found in $log"; exit 1; }
[ -n "$binding" ] || { echo "signup did not set a binding cookie"; exit 1; }
session=$(curl -fsS -D - -o /dev/null -X POST "$base/api/v1/auth/verify-email" -H "$json" \
  -H "cookie: __Host-signup=$binding" -H "origin: $base" -d "{\"token\":\"$token\"}" \
  | sed -n 's/^[Ss]et-[Cc]ookie: __Host-session=\([^;]*\).*/\1/p')

[ -n "$session" ] || { echo "email verification did not create a session"; exit 1; }

status=0
for path in /livez /readyz /api/v1/me; do
  result=$(oha -z "$duration" -c "$connections" --no-tui --output-format json -H "cookie: __Host-session=$session" "$base$path")
  p50=$(echo "$result" | jq '.latencyPercentiles.p50 * 1000')
  p99=$(echo "$result" | jq '.latencyPercentiles.p99 * 1000')
  rps=$(echo "$result" | jq '.summary.requestsPerSec | floor')
  errors=$(echo "$result" | jq '([.statusCodeDistribution | to_entries[] | select(.key | startswith("2") | not) | .value] | add // 0) + (.errorDistribution // {} | to_entries | map(select(.key | test("deadline") | not) | .value) | add // 0)')
  printf '%-12s p50=%.2fms p99=%.2fms rps=%s errors=%s\n' "$path" "$p50" "$p99" "$rps" "$errors"
  if ! awk -v p="$p99" -v b="$budget_ms" 'BEGIN { exit !(p <= b) }' || [ "$errors" -ne 0 ]; then
    echo "budget exceeded on $path (p99 limit ${budget_ms}ms, no errors allowed)"
    status=1
  fi
done
exit "$status"
