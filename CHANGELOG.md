# Changelog

All notable changes to the kernel contract and core modules. Breaking changes include a migration note.

## Unreleased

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

Migration note: the `kernel_audit` init migration changed (users can read their own organization-scoped audit rows for exports). Recreate development databases.

## 0.1.0 - 2026-11-25

First release:
- `kernel`: config, errors, `Module` trait, jobs and events, vault, audit, OpenAPI, test harness.
- Core modules: identity, tenancy, mail, billing, privacy, audit.
