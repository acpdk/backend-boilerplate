# Changelog

All notable changes to the kernel contract and core modules. Breaking changes include a migration note.

## Unreleased

Sign in with Apple:
- `apple` OIDC provider with a client secret signed per request from the Sign in with Apple key, `form_post` answered at `/auth/oidc/apple/callback` (cookies ignored on that route through `kernel::http::CookielessPaths`), the name kept from the first sign-in, a native iOS finish (`native`, `name`), and refresh tokens revoked on unlink and erasure (`identity.oauth_accounts.refresh_sealed`, `client_id`).
- `email_verified` is accepted as a boolean or the strings Apple sends.

Robots:
- Every response carries `X-Robots-Tag: noindex, nofollow, noarchive`, so no API response (`openapi.json`, problems, admin routes) can end up in a search index if a URL leaks. The browser-facing `robots.txt` lives in `frontend-boilerplate`, which fronts `/api`.

Push notifications:
- New `push` module: device registration per session (`PUT`/`DELETE /push/device`), encrypted tokens, delivery jobs to APNs (token auth, HTTP/2) and FCM HTTP v1, removal of tokens reported as gone, and its `PersonalData` declaration.
- `kernel::Notification` is the event modules publish to notify a person; `privacy` publishes `privacy.export_ready`.
- `reqwest` enables `http2`, which APNs requires.

Device attestation for native apps:
- `challenge-required` also accepts App Attest (iOS) and Play Integrity (Android) through `x-device-attestation`, with single-use challenges from `POST /auth/device-challenge` (`identity.device_challenges`). Off unless `IDENTITY_APPLE_APP_IDS` or `IDENTITY_PLAY_INTEGRITY_PACKAGE` is set.
- `kernel::google::ServiceAccount` signs Google OAuth assertions and caches the access token.
- `Service::guard` and `Service::challenge` take the `AppState`.

Security fixes from the first audit:
- Sign-up is bound to the browser with `__Host-signup`; confirming from another browser discards the sign-up password, and OIDC sign-in into an unconfirmed account does the same.
- Login lockout is per address and network, failures count for unknown addresses too, and a global threshold asks for Turnstile instead of locking the owner out. Mail sent per address is capped at 5 per hour.
- Recovery codes are stored as keyed HMACs. Disabling TOTP signs out other devices.
- Members cannot change or remove members who hold permissions they lack; transfers and deletions re-check ownership under lock; erasure counts co-owners correctly under RLS.
- Paddle subscriptions must carry the `checkout_token` from `GET /orgs/{org_id}/billing`; events for deleted organizations are ignored.
- The job worker or HTTP server stopping now stops the process; `/readyz` also checks the vault database.
- Shredding a data key evicts it from every replica through `NOTIFY vault_shred`.
- `CF-Connecting-IP` is only trusted from `APP_TRUSTED_PROXIES` (default loopback; the compose stack trusts the cloudflared network).
- Resend validation errors are no longer retried. The restore drill fails when the restored data is older than `RESTORE_MAX_AGE_HOURS`.

Second audit:
- The request concurrency limit is global (it was per route), and metric labels use a fixed set of methods.
- Login, MFA and mail limits live in PostgreSQL (`kernel.rate_limits`, `SharedLimiter`): they hold across replicas and restarts, and every attempt counts before the password is checked. Without Turnstile, the per-address limit no longer locks the owner out.
- Password reset and magic link requests are processed by jobs, so their timing does not reveal whether an account exists. Issuing a token no longer revokes earlier ones; using one revokes the rest.
- Session, permission, API key and entitlement caches are evicted on every replica through `kernel::Broadcast`.
- API keys never exceed their creator's current permissions and stop working when the creator leaves. Role edits, member changes and invitations re-check the caller under lock. Invitations are rate limited.
- Jobs: exhausted leases are retired, dead jobs drop their payload, the claim query uses its indexes, and shutdown releases unfinished jobs.
- Erasure claims its request, cannot be cancelled while running and is resumed if its job dies. Deleting an organization shreds its key and removes its exports and template notes.
- Billing cancels subscriptions of deleted organizations and only stores the customer of an accepted, active subscription.
- OIDC sign-in reports `mfa_required`; linking a provider keeps the current session and answers `linked: true`.
- Deployment: `secrets.sh` fails on missing files, the firewall is enabled after the tunnel works, cloudflared runs from its image, the vault backup has its own drill, and CI tools are pinned.

Third audit:
- The cache broadcast and the vault key watcher survive database blips (reconnect with backoff and reset caches) instead of stopping the process, and keep running until requests and jobs have drained. Session evictions inside a transaction are announced on commit, and every cache ignores values read before an eviction (`kernel::Generation`).
- Jobs cut off at shutdown are aborted before their claim is released. The app container gets 40 s to stop.
- Confirming an address from another browser no longer signs that browser in (`login_required: true`). The `__Host-signup` binding is reused instead of overwritten.
- Production requires Turnstile (`IDENTITY_TURNSTILE_SECRET_FILE`). TOTP and recovery codes are also capped per day. The mail limit is keyed by network prefix, and networks the user signed in from bypass the per-address cap.
- Invitations stop working when the inviter leaves or loses the role; API key callers are re-checked under lock; invitation acceptance takes the organization lock first.
- The organization key is shredded by a retried job; export builds skip deleted subjects. Running erasures show as `in_progress` and cannot be requested twice. User exports include privacy requests; the template exports every note.
- Billing keeps the first Paddle customer of an organization, and reconcile continues past failing subscriptions.
- SSH reaches the host only from a network that only cloudflared joins; stopping nftables no longer flushes Docker's rules.

Fourth audit:
- Rolling back to an older image works after a release added migrations (migrators ignore versions they do not know).
- The cache broadcast sends on its listener connection and retries an unsent message, so a saturated pool no longer drops invalidations. The job worker backs off while the database is down instead of spinning.
- Promoting, demoting or removing an owner requires a recent sign-in, like transfer and delete. The per-recipient invitation limit is per organization.
- Password changes are rate limited before Argon2. A password reset revokes old confirmation links and clears the second-factor counters; confirmation links never touch credentials of an already verified account.
- The bootstrap installs `docker-buildx`; PostgreSQL containers get 60 s to stop.

Migration note: the `kernel_audit` init migration changed (users can read their own organization-scoped audit rows for exports). Recreate development databases.

## 0.1.0 - 2026-11-25

First release:
- `kernel`: config, errors, `Module` trait, jobs and events, vault, audit, OpenAPI, test harness.
- Core modules: identity, tenancy, mail, billing, privacy, audit.
