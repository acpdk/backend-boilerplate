# Deployment

## Accounts and services

| Service | Setup |
|---|---|
| VPS | EU provider (Hetzner, OVHcloud or Scaleway), Debian 13, 2+ vCPU, 4+ GB RAM, disk encryption if offered |
| Cloudflare | Zone for your domain, a locally managed tunnel, Access applications for `admin.` and `ssh.`. The frontend has its own tunnel and reaches `app` over the `backend_edge` network |
| Cloudflare R2 | Bucket with EU jurisdiction, API token limited to that bucket |
| Resend | Verified sending domain, API key, webhook to `/api/v1/webhooks/resend` (bounced, complained, suppressed) |
| Paddle | Sandbox first, then live. API key with subscription, customer and portal permissions; notification destination to `/api/v1/webhooks/paddle` for `subscription.*` |
| Google (optional) | OAuth client with redirect URI `https://app.example.com/auth/callback/google` |
| Apple (optional, required next to Google in iOS apps) | In Apple Developer: a Services ID with the domain and the return URL `https://app.example.com/api/v1/auth/oidc/apple/callback`, Sign in with Apple enabled on the app's bundle id, and a Sign in with Apple key (`.p8`) in `deploy/secrets/apple_signin_key` with its key id and team id |
| Turnstile | Widget for the frontend; its secret goes in `deploy/secrets/turnstile_secret`. Required in production: it is the account-wide brake on password guessing |
| Device attestation (optional) | For the mobile apps: `IDENTITY_APPLE_APP_IDS` for App Attest; `IDENTITY_PLAY_INTEGRITY_PACKAGE` and a Google service account key with the Play Integrity API enabled (`IDENTITY_GOOGLE_SERVICE_ACCOUNT_FILE`) for Android |
| Push (optional) | Apple: an APNs token key (`.p8`) with its key id and team id, and the app's bundle id as topic (`PUSH_APNS_*`). Android: a Firebase project for the app and a service account key with the Firebase Cloud Messaging API (`PUSH_FCM_SERVICE_ACCOUNT_FILE`) |

## First deploy

```sh
sudo deploy/host/bootstrap.sh
mkdir -p ~/.cloudflared
cf="docker run --rm -it --user $(id -u):$(id -g) -e HOME=/cf -v $HOME/.cloudflared:/cf/.cloudflared cloudflare/cloudflared:2026.11.2"
$cf tunnel login
$cf tunnel create backend
cp ~/.cloudflared/<tunnel-id>.json deploy/secrets/cloudflared_credentials.json
deploy/secrets.sh
cp deploy/.env.example deploy/.env
docker build -t registry.example.com/backend:1 . && docker push registry.example.com/backend:1
docker compose -f deploy/compose.yaml --env-file deploy/.env build postgres
docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --wait
```

Before `secrets.sh` and `up`:

- Edit `deploy/.env`: `APP_IMAGE` (the pushed image with its `@sha256:` digest, from `docker push`), `APP_PUBLIC_ORIGIN`, `MAIL_FROM`, `BACKUP_PREFIX` and `BACKUP_S3_ENDPOINT`.
- Put the provider keys in `deploy/secrets/` (`resend_api_key`, `resend_webhook_secret`, `paddle_api_key`, `paddle_webhook_secret`, `r2_access_key_id`, `r2_secret_access_key`). `secrets.sh` fails while any is missing and makes them readable by the containers.
- Edit `deploy/cloudflared/config.yaml` and `deploy/plans.toml`.
- Size `deploy/postgres/postgresql.conf` to the VPS memory.
- Copy `master_key`, `blind_index_key` and `backup_encryption_key` to offline storage.

After `up`, check that `ssh` through the tunnel works, then run `sudo systemctl enable --now nftables`. The firewall only accepts SSH from the tunnel, so enabling it earlier can lock you out.

## Releases

1. CI builds and tests the image. Push it to your registry and note the digest.
2. Set `APP_IMAGE=registry/backend@sha256:...` in `deploy/.env`.
3. Run `docker compose ... up -d --wait`. The `migrate` service applies migrations before `app` starts.
4. Roll back by setting the previous digest. Expand/contract migrations keep it compatible.

## Scheduled checks

Clone the repository to `/opt/backend` and add these lines with `sudo crontab -e` (root writes the log):

```cron
17 3 1 * * cd /opt/backend && docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm --no-deps -e RESTORE_CHECK_SQL="SELECT count(*) FROM identity.users" backup restore-check.sh >> /var/log/restore-check.log 2>&1
47 3 1 * * cd /opt/backend && docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm --no-deps -e RESTORE_CHECK_DATABASE=vault -e RESTORE_MAX_AGE_HOURS=0 -e RESTORE_CHECK_SQL="SELECT count(*) FROM vault.data_keys" vault-backup restore-check.sh >> /var/log/restore-check.log 2>&1
```

Watch `/metrics` on the internal network: `http_request_duration_seconds`, `jobs_total{outcome="error"}` and `audit_events_total`.
