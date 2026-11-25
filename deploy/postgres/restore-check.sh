#!/bin/sh
set -eu
. /usr/local/bin/walg-env.sh
target=$(mktemp -d /tmp/restore.XXXXXX)
chmod 0700 "$target"
wal-g backup-fetch "$target" LATEST
touch "$target/recovery.signal"
cat >> "$target/postgresql.auto.conf" <<CONF
restore_command = '. /usr/local/bin/walg-env.sh && wal-g wal-fetch %f %p'
listen_addresses = ''
unix_socket_directories = '/tmp'
archive_mode = off
CONF
pg_ctl -D "$target" -w -t 600 start >/dev/null
until psql -h /tmp -d postgres -Atc "SELECT NOT pg_is_in_recovery()" 2>/dev/null | grep -q t; do sleep 2; done
psql -h /tmp -d "${RESTORE_CHECK_DATABASE:-app}" -v ON_ERROR_STOP=1 -Atc "${RESTORE_CHECK_SQL:-SELECT count(*) FROM pg_tables}"
pg_ctl -D "$target" -w stop >/dev/null
rm -rf "$target"
echo "restore check passed"
