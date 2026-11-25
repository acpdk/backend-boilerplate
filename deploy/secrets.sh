#!/bin/sh
set -eu

dir="$(cd "$(dirname "$0")" && pwd)/secrets"
umask 077
mkdir -p "$dir"
chmod 0700 "$dir"

for name in db_superuser_password db_migrator_password db_app_password \
  vault_superuser_password vault_migrator_password vault_app_password \
  master_key blind_index_key backup_encryption_key password_pepper; do
  [ -s "$dir/$name" ] || openssl rand -hex 32 > "$dir/$name"
done

missing=0
for name in resend_api_key resend_webhook_secret paddle_api_key paddle_webhook_secret turnstile_secret \
  r2_access_key_id r2_secret_access_key cloudflared_credentials.json; do
  [ -s "$dir/$name" ] || { echo "missing $dir/$name" >&2; missing=1; }
done

find "$dir" -type f ! -name .gitkeep -exec chmod 0444 {} +
[ "$missing" -eq 0 ] || exit 1
echo "store master_key, blind_index_key and backup_encryption_key offline: without them backups cannot be read"
