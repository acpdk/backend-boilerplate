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

Migration note: the `kernel_audit` init migration changed (users can read their own organization-scoped audit rows for exports). Recreate development databases.

## 0.1.0 - 2026-11-25

First release:
- `kernel`: config, errors, `Module` trait, jobs and events, vault, audit, OpenAPI, test harness.
- Core modules: identity, tenancy, mail, billing, privacy, audit.
