# Backend Boilerplate

Rust foundation for subscription SaaS backends: modular monolith on Axum and PostgreSQL 18, deployed with Docker behind Cloudflare Tunnel. Design and roadmap: [PLAN.md](PLAN.md).

## Layout

| Path | Purpose |
|---|---|
| `crates/kernel` | Config, errors, `Module` trait, job queue and events, HTTP stack, database helpers |
| `modules/identity` | Users, sessions, passwords, TOTP, recovery codes, passkeys |
| `modules/tenancy` | Organizations, memberships, roles, invitations, API keys, `Member` extractor |
| `modules/mail` | Resend delivery, Svix-verified webhooks, suppression list |
| `modules/billing` | Paddle subscriptions, plan catalog, entitlements, customer portal |
| `modules/privacy` | Consents with GPC, data exports, account erasure |
| `modules/audit` | Security log for users, audit log for organizations |
| `app/` | Product code. Upstream never touches it |
| `modules/_template` | Complete example module (`notes`) to copy for new features |
| `server/` | Binary: `serve`, `migrate`, `ropa` and `openapi` |
| `docs/` | Guides: modules, upgrading, deployment, incident response, legal outlines |
| `openapi.json` | Generated API contract (`cargo run -p server -- openapi`) |
| `deploy/` | Compose stack, PostgreSQL, cloudflared, host hardening |

## Development

Requirements: Rust (pinned by `rust-toolchain.toml`), Docker, `sqlx-cli`.

```sh
docker run -d --name pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:18
export SQLX_OFFLINE=true
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/dev
export APP_ENV=development APP_PUBLIC_ORIGIN=http://localhost:8080 APP_DATABASE_URL=$DATABASE_URL APP_LOG_FORMAT=pretty
export APP_MASTER_KEY=$(openssl rand -hex 32) APP_BLIND_INDEX_KEY=$(openssl rand -hex 32) BILLING_PLANS_FILE=deploy/plans.toml
sqlx database create
cargo run -p server -- migrate
sqlx migrate run --ignore-missing --source modules/_template/migrations
cargo run -p server
```

`SQLX_OFFLINE=true` makes the query macros check against `.sqlx/` instead of the database, as in CI. Without it, the macros query `DATABASE_URL` while compiling, and the server can't be built to run the migrations that database is still missing. `cargo sqlx prepare` always uses the database, so the last migration creates the `_template` module's tables it needs.

Checks run by CI:

```sh
export SQLX_OFFLINE=true
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
sqlx migrate run --ignore-missing --source modules/_template/migrations
cargo sqlx prepare --workspace --check
cargo deny check && cargo audit && cargo vet
```

After changing a query, run `cargo sqlx prepare --workspace` and commit `.sqlx/`.

## API overview

All routes live under `/api/v1`, and the full contract is served at `/api/v1/openapi.json`. Generate a typed client with `npx openapi-typescript@7.13.0 openapi.json -o api.d.ts`. Browsers authenticate with the `__Host-session` cookie; machine clients send `Authorization: Bearer sk_...` on organization routes.

Native apps (Android, iOS) cannot use the cookie. They send `x-session-transport: bearer` on the sign-in requests (`/auth/login`, `/auth/verify-email`, `/auth/magic-link/verify`, `/auth/oidc/{provider}/finish`, `/auth/passkeys/login/finish`, `/auth/mfa/*`, `/auth/totp/confirm`), and the response carries the session as `session_token` (`ss_...`) in the JSON body instead of a cookie. Every later request sends `Authorization: Bearer ss_...`. When the second factor or TOTP enrolment rotates the session, the response carries the new token. The server issues a bearer token only to requests without `Origin` and `Sec-Fetch-Site`, which browsers always send and scripts cannot remove, so a script on the web origin can never read a session token. Bearer sessions are the same rows as cookie sessions: same timeouts, listed under devices and revoked the same way. Requests without cookies are not subject to the CSRF guard. Ceremonies that browsers bind with a cookie (`__Host-signup`, `__Host-magic`, `__Host-oidc`) give native clients the binding as `binding` in the JSON body instead; the app sends it back as `x-client-binding` when it completes the ceremony (`/auth/verify-email`, `/auth/magic-link/verify`, `/auth/oidc/{provider}/finish`). The header is read only from native requests, so browsers keep the cookie. OIDC uses the same `redirect_uri` (`/auth/callback/{provider}`): with Universal Links and App Links, that URL opens the app when it is installed. Passkeys created in the Android app have the origin `android:apk-key-hash:<sha256 of the signing certificate, base64url>`; list the hashes of the release and upload keys in `IDENTITY_ANDROID_APK_KEY_HASHES` (comma separated). iOS apps use the web origin through associated domains.

Sign in with Apple is the `apple` OIDC provider (`IDENTITY_OIDC_PROVIDERS=google,apple`). The server signs Apple's client secret itself with the Sign in with Apple key (`IDENTITY_OIDC_APPLE_KEY_FILE`, `IDENTITY_OIDC_APPLE_KEY_ID`, `IDENTITY_OIDC_APPLE_TEAM_ID`), so there is no secret to rotate. On the web the client is the Services ID (`IDENTITY_OIDC_APPLE_CLIENT_ID`); Apple posts the answer (`form_post`) to `/api/v1/auth/oidc/apple/callback`, which keeps the name Apple sends on the first sign-in and redirects to `/auth/callback/apple` like any other provider. That route ignores cookies, because a cross-site POST would otherwise trip the CSRF guard. The iOS app signs in natively: it starts the ceremony as usual, passes the `nonce` from the returned URL to `ASAuthorizationAppleIDRequest`, and finishes with `{ "code", "state", "native": true, "name" }`; the server exchanges the code as the app's bundle id (`IDENTITY_OIDC_APPLE_NATIVE_CLIENT_ID`). The refresh token is kept, encrypted, and revoked with Apple when the person unlinks Apple or erases the account, as App Review requires.

Native apps cannot show Turnstile, so they answer `challenge-required` with device attestation. The app asks for a single-use challenge (`POST /auth/device-challenge`, valid for 5 minutes) and retries the refused request with `x-device-attestation: <platform> <challenge> <proof>`. On iOS the platform is `apple` and the proof is an App Attest attestation object (base64url) whose client data hash is the SHA-256 of the challenge; the server checks the certificate chain up to the Apple App Attestation Root CA, the nonce, the app id (`IDENTITY_APPLE_APP_IDS`, comma-separated `TEAMID.bundle.id`), the counter and the environment (development keys only outside production). On Android the platform is `google` and the proof is a Play Integrity token requested with the challenge as `requestHash`; the server decodes it with Google (`IDENTITY_PLAY_INTEGRITY_PACKAGE` and a service account key in `IDENTITY_GOOGLE_SERVICE_ACCOUNT_FILE` with access to the Play Integrity API) and requires a Play-recognized app signed with one of `IDENTITY_ANDROID_APK_KEY_HASHES`, on a device that meets device integrity. Without either setting the endpoint answers `not-found` and only Turnstile answers the challenge. Each challenge is consumed on first use, whether the proof is valid or not.

Push notifications (`push` module): a signed-in app registers its device token with `PUT /push/device` (`{ "platform": "apns" | "fcm", "token": "...", "sandbox": false }`) and removes it with `DELETE /push/device`. Each session holds at most one device, the token is encrypted with the user's data key, and it disappears with the session (sign-out, revocation, expiry) or the account. A token registered again by another account moves to that account. Modules notify a person by publishing `kernel::Notification { user_id, kind, id }` inside their transaction; the `push` module sends it to each device of that user. Payloads carry only `kind` and `id`, never personal data: APNs gets an alert whose `loc-key` is the kind (the app holds the text), FCM gets a data message addressed to the Firebase installation ID (`fid`, which the Android app registers since `firebase-messaging` 25.1) and the app shows the notification. Tokens that the provider reports as gone are deleted; provider outages retry the job. `privacy` sends `privacy.export_ready` with the request id when an export is ready. Configure APNs with `PUSH_APNS_KEY_FILE` (the `.p8` token key), `PUSH_APNS_KEY_ID`, `PUSH_APNS_TEAM_ID` and `PUSH_APNS_TOPIC` (the bundle id), and FCM with `PUSH_FCM_SERVICE_ACCOUNT_FILE` (a service account key with the Firebase Cloud Messaging API). A platform without settings answers `not-found` on registration.

| Area | Routes |
|---|---|
| Sign-in options | `POST /auth/magic-link`, `/auth/magic-link/verify`, `GET /auth/providers`, `POST /auth/oidc/{provider}/{start,link,finish}`, `GET /auth/oidc`, `DELETE /auth/oidc/{provider}` |
| Account | `POST /auth/signup`, `/auth/verify-email`, `/auth/login`, `/auth/logout`, `/auth/reauthenticate`, `GET/PATCH /me` |
| Passwords | `POST /auth/password`, `/auth/password/forgot`, `/auth/password/reset` |
| Devices | `GET/DELETE /auth/sessions`, `DELETE /auth/sessions/{id}` |
| Second factor | `POST/DELETE /auth/totp`, `POST /auth/totp/confirm`, `/auth/mfa/totp`, `/auth/mfa/recovery` |
| Passkeys | `GET /auth/passkeys`, `DELETE /auth/passkeys/{id}`, `POST /auth/passkeys/{register,login}/{start,finish}` |
| Organizations | `GET/POST /orgs`, `GET/PATCH/DELETE /orgs/{org_id}`, `POST /orgs/{org_id}/transfer` |
| Members and roles | `/orgs/{org_id}/members[/{user_id}]`, `/orgs/{org_id}/roles[/{role_id}]` |
| Invitations | `/orgs/{org_id}/invitations[/{id}]`, `POST /invitations/accept` |
| API keys | `/orgs/{org_id}/api-keys[/{id}]` |
| Billing | `GET /billing/plans`, `GET /orgs/{org_id}/billing`, `POST /orgs/{org_id}/billing/portal` |
| Privacy | `GET/PUT /privacy/consents`, `GET/POST /privacy/exports`, `GET /privacy/exports/{id}`, `GET/POST/DELETE /privacy/erasure`, `/orgs/{org_id}/exports[/{id}]` |
| Audit | `GET /me/security-log`, `GET /orgs/{org_id}/audit-log` |
| Webhooks | `POST /webhooks/resend`, `POST /webhooks/paddle` |

Email links point to `{APP_PUBLIC_ORIGIN}/verify-email`, `/reset-password` and `/accept-invitation`, with the token in the URL fragment (`#token=...`) so it never reaches server logs or `Referer` headers. Sign-up sets a `__Host-signup` cookie. When the address is confirmed from another browser, the password chosen at sign-up is discarded, no session is created and `POST /auth/verify-email` answers `login_required: true`: the user signs in with a magic link or a password reset. Nobody can pre-register someone else's address with a password they know, or log a victim into an attacker's account with a confirmation link. Repeated failed logins lock that address for the client's network for 15 minutes; across all networks they trigger Turnstile, which production requires.

Errors follow RFC 9457. Besides the usual statuses, clients handle these problem types:

| Problem | Client action |
|---|---|
| `/problems/mfa-required` | Ask for a second factor |
| `/problems/step-up-required` | Ask the user to re-enter a credential |
| `/problems/challenge-required` | Show Turnstile and retry with `x-turnstile-token`; native apps answer with device attestation (`x-device-attestation`) |
| `/problems/device-bound-required` | Ask an admin to sign in with a hardware-bound passkey |
| `/problems/upgrade-required` | Offer a plan upgrade |

## Sending email

```rust
let notice = Notice {
    subject: "Report ready".into(),
    heading: "Your report is ready".into(),
    paragraphs: vec!["It includes last month's activity.".into()],
    action: Some(Action { label: "Open report".into(), url }),
};
let message = Message::notice(&state, &locale, &email, &notice)?;
queue_mail(&state, &mut tx, &message).await?;
```

The message is queued in the same transaction as the business change and delivered by the job worker. Outside production, without `RESEND_API_KEY_FILE`, messages are written to the log.

## Plans and entitlements

Plans live in `deploy/plans.toml` and map Paddle price ids to features and limits:

```toml
[free]
limits = { members = 3 }

[plans.pro]
prices = ["pri_..."]
features = ["exports"]
limits = { members = 25 }
```

Gate product features with:

```rust
let entitlements = billing::entitlements(&state, member.org_id).await?;
entitlements.require("exports")?;
entitlements.require_below("members", current_members)?;
```

The checkout runs in the browser with Paddle.js. Pass `checkout.custom_data` from `GET /orgs/{org_id}/billing` unchanged as `customData`. It carries a `checkout_token` (only for members with `billing.manage`) that binds the subscription to the organization, and webhooks without a valid token are ignored.

## Personal data

Encrypt personal fields with the subject's key and look them up through the blind index:

```rust
let vault = state.vault()?;
let sealed = vault.encrypt(user_id, "notes.body", &body).await?;
let body = vault.decrypt(user_id, "notes.body", &sealed).await?;
let index = vault.blind_index(&normalized_email);
```

A module that stores personal data implements `kernel::privacy::PersonalData` and returns it from `Module::personal_data`. Its `export` and `erase` then run automatically for data exports, account erasure and `server ropa`. Record security-relevant actions with `kernel::audit::record`.

## Adding a module

See [docs/modules.md](docs/modules.md) and copy `modules/_template`. In short:

```rust
use std::time::Duration;

use axum::{Router, routing::get};
use kernel::{AppError, AppState, JobSpec, Module, Trigger};
use sqlx::migrate::Migrator;

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

pub struct Notes;

impl Module for Notes {
    fn name(&self) -> &'static str {
        "notes"
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new().route("/notes", get(|| async { "[]" }))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![JobSpec::new("notes.cleanup", Trigger::Every(Duration::from_secs(3600)), cleanup)]
    }
}

async fn cleanup(state: AppState, (): ()) -> Result<(), AppError> {
    sqlx::query("DELETE FROM notes.notes WHERE deleted_at < now() - interval '30 days'")
        .execute(&state.db)
        .await?;
    Ok(())
}
```

Protect organization routes with the `tenancy::Member` extractor and `member.require(PERMISSION)?`, declare permissions in `Module::permissions`, and query tenant tables inside `member.tx(&state.db)` so RLS applies. Register the module in `app/src/lib.rs`. Migration files are named `<UTC timestamp>_<module>_<name>.sql`, create their own schema and grant the `app` role only what it needs. Routes are served under `/api/v1`.

## Deployment

On a fresh Debian 13 VPS in the EU:

```sh
sudo deploy/host/bootstrap.sh
mkdir -p ~/.cloudflared
cf="docker run --rm -it --user $(id -u):$(id -g) -e HOME=/cf -v $HOME/.cloudflared:/cf/.cloudflared cloudflare/cloudflared:2026.11.2"
$cf tunnel login
$cf tunnel create backend
cp ~/.cloudflared/<tunnel-id>.json deploy/secrets/cloudflared_credentials.json
deploy/secrets.sh
cp deploy/.env.example deploy/.env
docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --wait
```

Once `ssh` through the tunnel works, close every other way in with `sudo systemctl enable --now nftables`. Do it last: the firewall only accepts SSH from the tunnel.

Put the provider keys in `deploy/secrets/` before running `secrets.sh`: it fails while any is missing and makes every file readable by the containers. It generates database passwords, the master key, the blind index key, the backup encryption key and the pepper. Copy `master_key`, `blind_index_key` and `backup_encryption_key` to offline storage: without them, encrypted data and backups cannot be recovered.

Backups go to Cloudflare R2. Create a bucket with EU jurisdiction and an API token limited to it, then set `BACKUP_PREFIX=s3://bucket` and `BACKUP_S3_ENDPOINT=https://ACCOUNT_ID.eu.r2.cloudflarestorage.com` in `.env`, and put the token in `secrets/r2_access_key_id` and `secrets/r2_secret_access_key`. Run the restore drill monthly:

```sh
docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm --no-deps \
  -e RESTORE_CHECK_SQL="SELECT count(*) FROM identity.users" backup restore-check.sh
docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm --no-deps -e RESTORE_CHECK_DATABASE=vault \
  -e RESTORE_MAX_AGE_HOURS=0 -e RESTORE_CHECK_SQL="SELECT count(*) FROM vault.data_keys" vault-backup restore-check.sh
```

Every encrypted column depends on the vault backup, so check both.

The drill fails when the newest restored transaction is older than `RESTORE_MAX_AGE_HOURS` (24 by default, 0 skips the check for the rarely written vault). It restores into `/tmp`, which lives in memory. For databases larger than half of the RAM, mount a disk directory writable by the `postgres` user and point `RESTORE_DIR` at it.

Production also requires `IDENTITY_PASSWORD_PEPPER_FILE` (generated by `secrets.sh`), `deploy/secrets/resend_api_key`, `deploy/secrets/resend_webhook_secret` (the `whsec_...` value of the Resend webhook) and `MAIL_FROM` on a domain verified in Resend, `deploy/secrets/paddle_api_key`, `deploy/secrets/paddle_webhook_secret` (the `pdl_ntfset_...` key of the notification destination pointing at `/api/v1/webhooks/paddle`) and `PADDLE_ENVIRONMENT` (`sandbox` or `production`). Fill `deploy/plans.toml` with your price ids. Before the first start, edit `deploy/cloudflared/config.yaml` (tunnel id, hostnames, Access team and audience tags) and size `deploy/postgres/postgresql.conf` to the VPS memory.

## Continuous integration

CI runs in two tiers on GitHub-hosted runners. Every job except `fuzz` and `semver` is a required check on `main`.

| Tier | When | What it runs |
|------|------|--------------|
| `ci-fast` | every pull request to `main` and the merge queue | format, Clippy, tests, migrations, the SQLx cache and the OpenAPI document (`check`), and gitleaks over the history (`secrets`) |
| `ci-full` | every pull request to `main`, the merge queue and every night | `cargo deny`, `cargo audit`, `cargo vet` and `zizmor`, line coverage with a floor of 80% (`coverage`), the fuzz targets (`fuzz`, 30 s each, 5 min at night), the public API of the kernel and core modules against the base of the change (`semver`, not at night), the latency budget, and the container images |

`scripts/ci.sh` runs locally what CI runs without Docker, except `zizmor` and the fuzz targets. It needs the environment above, a running PostgreSQL, `sqlx-cli`, `cargo-llvm-cov`, `cargo-deny`, `cargo-audit`, `cargo-vet` and Node.

`scripts/fuzz.sh` runs the fuzz targets with a nightly toolchain and `cargo-fuzz`; `FUZZ_SECONDS` sets the time per target. The targets live in `fuzz/` and cover the parsers that read untrusted input: App Attest objects, ID token claims and the mail and billing webhook signatures. A crash leaves its input in `fuzz/artifacts`, which CI uploads as an artifact; fix it in a pull request that adds the input to `fuzz/seeds`.

`scripts/semver.sh` runs `cargo-semver-checks` on the kernel and the core modules against `BASELINE` (default `origin/main`). A breaking change fails it until the workspace `version` in `Cargo.toml` is raised (the minor number while it is 0.x) and `CHANGELOG.md` has its migration note.

The nightly run checks `main` against new advisories and base images even when nothing changed.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately, as [SECURITY.md](SECURITY.md) explains. Known limits and shortcuts are listed in [docs/debt.md](docs/debt.md).

## License

MIT, see [LICENSE](LICENSE).
