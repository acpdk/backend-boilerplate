#!/bin/sh
case "$BACKUP_PREFIX" in
  s3://*)
    export WALG_S3_PREFIX="$BACKUP_PREFIX"
    export AWS_ENDPOINT="$BACKUP_S3_ENDPOINT" AWS_REGION=auto AWS_S3_FORCE_PATH_STYLE=true
    AWS_ACCESS_KEY_ID="$(cat /run/secrets/r2_access_key_id)"
    AWS_SECRET_ACCESS_KEY="$(cat /run/secrets/r2_secret_access_key)"
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    ;;
  *)
    mkdir -p "$BACKUP_PREFIX"
    export WALG_FILE_PREFIX="$BACKUP_PREFIX"
    ;;
esac
export WALG_LIBSODIUM_KEY_PATH=/run/secrets/backup_encryption_key WALG_LIBSODIUM_KEY_TRANSFORM=hex
export WALG_COMPRESSION_METHOD=zstd
