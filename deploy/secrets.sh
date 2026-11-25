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

for name in resend_api_key resend_webhook_secret paddle_api_key paddle_webhook_secret cloudflared_credentials.json; do
  [ -s "$dir/$name" ] || echo "missing $dir/$name" >&2
done
for name in resend_api_key resend_webhook_secret paddle_api_key paddle_webhook_secret; do
  [ ! -f "$dir/$name" ] || chmod 0444 "$dir/$name"
done
