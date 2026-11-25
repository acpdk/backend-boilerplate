#!/bin/sh
set -eu

dir="$(cd "$(dirname "$0")" && pwd)/secrets"
umask 077
mkdir -p "$dir"
chmod 0700 "$dir"

for name in db_superuser_password db_migrator_password db_app_password password_pepper; do
  [ -s "$dir/$name" ] || openssl rand -hex 32 > "$dir/$name"
done
chmod 0444 "$dir"/db_* "$dir"/password_pepper

[ -s "$dir/cloudflared_credentials.json" ] || echo "copy the tunnel credentials to $dir/cloudflared_credentials.json" >&2
