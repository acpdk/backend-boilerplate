#!/bin/sh
set -eu
. /usr/local/bin/walg-env.sh
target=$(mktemp -d "${RESTORE_DIR:-/tmp}/restore.XXXXXX")
chmod 0700 "$target"
trap 'pg_ctl -D "$target" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$target"' EXIT
wal-g backup-fetch "$target" LATEST
touch "$target/recovery.signal"
cat >> "$target/postgresql.auto.conf" <<CONF
restore_command = '. /usr/local/bin/walg-env.sh && wal-g wal-fetch %f %p'
listen_addresses = ''
unix_socket_directories = '/tmp'
archive_mode = off
CONF
pg_ctl -D "$target" -w -t 600 start >/dev/null
deadline=$(($(date +%s) + ${RESTORE_TIMEOUT_SECS:-3600}))
until psql -h /tmp -d postgres -Atc "SELECT NOT pg_is_in_recovery()" 2>/dev/null | grep -q t; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "restore did not finish recovery" >&2; exit 1; }
  sleep 2
done
fresh=$(psql -h /tmp -d postgres -Atc "SELECT coalesce(pg_last_xact_replay_timestamp() > now() - make_interval(hours => ${RESTORE_MAX_AGE_HOURS:-24}), false)")
[ "$fresh" = t ] || { echo "restored data is older than ${RESTORE_MAX_AGE_HOURS:-24} hours" >&2; exit 1; }
psql -h /tmp -d "${RESTORE_CHECK_DATABASE:-app}" -v ON_ERROR_STOP=1 -Atc "${RESTORE_CHECK_SQL:-SELECT count(*) FROM pg_tables}"
echo "restore check passed"
