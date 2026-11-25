#!/bin/sh
set -eu
. /usr/local/bin/walg-env.sh
export PGHOST=/var/run/postgresql PGUSER=postgres PGDATABASE=postgres
PGPASSWORD="$(cat /run/secrets/db_superuser_password)"
export PGPASSWORD
data=/var/lib/postgresql/18/docker
interval="${BACKUP_FULL_INTERVAL_SECS:-86400}"
last_full=0

while true; do
  for wal in /wal/*; do
    [ -f "$wal" ] || continue
    wal-g wal-push "$wal" && rm -f "$wal"
  done
  now=$(date +%s)
  if [ $((now - last_full)) -ge "$interval" ]; then
    wal-g backup-push "$data"
    wal-g delete retain FULL "$BACKUP_RETAIN_FULL" --confirm
    last_full=$now
  fi
  sleep "${BACKUP_POLL_SECS:-30}"
done
