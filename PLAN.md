# Backend Boilerplate — Implementation Plan

Rust backend foundation for subscription SaaS products. Self-hosted on a Debian VPS behind Cloudflare Tunnel, running in Docker, backed by PostgreSQL, billing through Paddle, email through Resend.

Status: design approved for implementation. Last research pass: 2026-11-25.

---

## 1. Goals

| Goal | Definition of done |
|---|---|
| Reusable base | A new product is built by adding modules in `app/` without editing core code |
| Upgradable | Core updates arrive via `git merge upstream`; breaking changes surface as compiler errors |
| Secure by default | OWASP Top 10:2025 and NIST SP 800-63B-4 addressed; insecure config refuses to start |
| Privacy compliant | GDPR, UK GDPR, CCPA/CPRA (+ US state laws with GPC), LGPD, PIPEDA, EU Data Act primitives built in |
| Fast | p99 < 1 ms for cached authenticated reads, p99 < 10 ms with a DB round-trip, measured at the origin |
| Minimal | Smallest dependency set and code surface that meets the goals above |

Non-goals: microservices, ORM, GraphQL, JWT, Kubernetes, built-in admin UI.

---

## 2. Code Principles

These rules apply to every line in the repository.

1. English only: identifiers, errors, logs, docs, commit messages.
2. No comments in code. Names, types and small functions carry the meaning. Rationale lives in this plan and in commit messages.
3. Minimal code: no abstraction without two real implementations or an external boundary (email, billing, key storage). No generic repository layer; plain SQLx functions per module.
4. Parse, don't validate: newtypes (`Email`, `Password`, `UserId`, `OrgId`) are constructed only at the boundary and trusted afterwards.
5. Fail closed: any error in authentication, authorization, signature verification or entitlement checks denies access.
6. One way to do each thing: one error type, one job queue, one config loader, one HTTP client.
7. `#![forbid(unsafe_code)]` everywhere.
8. Workspace lints (`Cargo.toml` `[workspace.lints]`): `clippy::pedantic` warn, deny `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `print_stdout`, `print_stderr` outside tests. CI runs with `-D warnings`.
9. Files stay small and focused; a module folder reads top-down: `mod.rs` → `routes.rs` → `service.rs` → `store.rs`.

---

## 3. Technology Stack

Exact versions are pinned at scaffold time with `cargo add` and locked in `Cargo.lock`. The toolchain is pinned in `rust-toolchain.toml` to the current stable release.

| Concern | Choice |
|---|---|
| Language | Rust stable, edition 2024 |
| Runtime | `tokio` |
| HTTP | `axum` 0.8, `tower`, `tower-http` |
| Database | PostgreSQL 18, `sqlx` (compile-time checked queries, offline mode in CI) |
| Serialization | `serde`, `serde_json` |
| OpenAPI | `utoipa` (OpenAPI 3.1) → generated TypeScript client |
| Outbound HTTP | `reqwest` with `rustls` (X25519MLKEM768 hybrid key exchange enabled) |
| Password hashing | `argon2` (Argon2id) |
| Passkeys | `webauthn-rs` |
| TOTP | `totp-rs` |
| OAuth / OIDC | `openidconnect` (Authorization Code + PKCE) |
| Crypto | `aes-gcm` (AES-256-GCM), `hmac` + `sha2`, `rand` |
| Time | `time` (`chrono` is flagged unmaintained by RUSTSEC-2026-0543) |
| In-process cache | `moka` |
| Templates | `askama` |
| Errors | `thiserror` |
| Observability | `tracing`, `tracing-subscriber` (JSON), optional `opentelemetry-otlp`, Prometheus metrics |
| Allocator | `mimalloc` |
| Testing | `sqlx::test`, `tower::ServiceExt::oneshot`, `proptest`, `cargo-fuzz` |

No Redis/Valkey until there is more than one app node. No message broker: PostgreSQL is the queue.

---

## 4. Architecture

### 4.1 Modular monolith

One binary, many modules. Each module is a crate that owns:

- its PostgreSQL schema (`identity.*`, `billing.*`, …)
- its migrations
- its routes
- its permissions
- its event handlers and scheduled jobs
- its personal-data declaration (for GDPR export, erasure and RoPA)

Modules never query another module's schema. They interact through:

1. **Public Rust API** of the other crate (read-only queries, e.g. `identity::find_user`).
2. **Domain events** published through the transactional outbox (writes and side effects).

### 4.2 Repository layout

```
.
├── Cargo.toml                  workspace, shared deps, lints, release profile
├── rust-toolchain.toml
├── deny.toml                   cargo-deny policy
├── supply-chain/               cargo-vet audits
├── crates/
│   └── kernel/                 config, errors, state, Module trait, events, jobs,
│                               crypto, http middleware, db helpers, test utils
├── modules/
│   ├── identity/               users, credentials, sessions, passkeys, TOTP, OAuth, API keys
│   ├── tenancy/                organizations, memberships, roles, invitations
│   ├── billing/                Paddle customers, subscriptions, entitlements, webhooks
│   ├── mail/                   Resend delivery, templates, suppression list, webhooks
│   ├── privacy/                consents, GPC, DSAR export/erasure, retention, RoPA
│   └── audit/                  append-only audit log, security alerts
├── app/                        product code: user-owned, never touched by upstream
│   └── src/lib.rs              pub fn modules() -> Vec<Box<dyn Module>>
├── server/                     binary: composes kernel + core modules + app::modules()
├── deploy/
│   ├── compose.yaml
│   ├── cloudflared/config.yaml
│   ├── postgres/postgresql.conf
│   └── host/                   nftables rules, sysctl, unattended-upgrades
└── .github/workflows/
```

### 4.3 Module contract

The only extension point. Kept deliberately small. Implemented in phase 1:

```rust
pub trait Module: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn migrations(&self) -> &'static Migrator;
    fn routes(&self) -> Router<AppState>;
    fn jobs(&self) -> Vec<JobSpec>;
}

pub enum Trigger {
    Manual,
    Event(&'static str),
    Every(Duration),
}
```

A `JobSpec` covers event subscriptions, background jobs and schedules through its `Trigger`, so one method replaces three.

Added in later phases, always as methods with defaults so existing modules keep compiling:

- `fn permissions(&self) -> &'static [Permission]` (phase 2)
- `fn personal_data(&self) -> Option<Arc<dyn PersonalData>>` (phase 5), where `PersonalData` exposes `declaration`, `export` and `erase`

Every method except `name` has a default implementation returning empty, so a minimal module is a handful of lines.

### 4.4 Upgrade model

- The boilerplate repository is the `upstream` remote. Product repositories merge from it.
- Product code lives only in `app/` and in new folders under `modules/` prefixed with the product name. Upstream never edits those paths, so merges do not conflict.
- `kernel` follows SemVer. Breaking changes are listed in `CHANGELOG.md` with a migration note; the compiler points to every call site that needs adjusting.
- Optional core modules are Cargo features of `server` (`oauth`, `passkeys`, `billing`, `api-keys`). Disabling one removes its code from the binary.

### 4.5 Events and jobs

Single table `kernel.jobs`, used for domain events, background work and schedules.

- `publish(&mut tx, event)` inserts one job row per subscriber inside the caller's transaction, so the event exists only if the business write commits.
- Workers claim rows with `FOR UPDATE SKIP LOCKED` and wake through `LISTEN/NOTIFY`. There is no polling under load.
- Delivery is at least once with exponential backoff and a dead-letter state. Handlers are idempotent by event id.
- Schedules (retention, cleanup, reconciliation) are rows with `run_at`, rescheduled after each run. No cron dependency.

### 4.6 Request pipeline

Middleware order, outermost first:

1. Request id + tracing span
2. Panic catcher → 500 problem response
3. Timeout (default 10 s) and body limit (default 1 MiB)
4. Concurrency limit + load shedding (503 with `Retry-After`)
5. Real client IP from `CF-Connecting-IP`, trusted only when the connection comes from `APP_TRUSTED_PROXIES` (the cloudflared network)
6. Rate limit (IP and account buckets in `moka`)
7. CSRF guard: unsafe methods require `Sec-Fetch-Site: same-origin` (or a matching `Origin`) unless authenticated with an API key
8. GPC detection (`Sec-GPC: 1`) attached to the request context
9. Session or API-key resolution → `Actor` extractor
10. Handler: `RequirePermission<P>`, `RequireEntitlement<F>` and `RecentAuth` extractors

Errors are a single `AppError` mapped to RFC 9457 `application/problem+json`. Internal details are logged, never returned.

---

## 5. Data Model

### 5.1 Conventions

- Primary keys: `uuid` generated with PostgreSQL 18 native `uuidv7()` (time-ordered, index friendly).
- Timestamps: `timestamptz`, UTC.
- Every tenant-scoped table has `org_id` as the first column of its composite indexes.
- Money is never stored as floats; billing amounts are mirrored from Paddle as integer minor units plus currency.
- Personal data columns that identify a person are encrypted (see §7.3).

### 5.2 Schemas

| Schema | Main tables |
|---|---|
| `kernel` | `jobs` |
| `identity` | `users`, `password_credentials`, `passkeys`, `totp_secrets`, `recovery_codes`, `oauth_accounts`, `sessions`, `api_keys`, `one_time_tokens` |
| `tenancy` | `organizations`, `memberships`, `roles`, `role_permissions`, `invitations` |
| `billing` | `customers`, `subscriptions`, `transactions`, `webhook_events` |
| `mail` | `messages`, `suppressions`, `webhook_events` |
| `privacy` | `consents`, `data_requests`, `retention_runs` |
| `audit` | `events` |

Key material lives in a separate database, `vault` (see §7.3).

### 5.3 Database roles

| Role | Rights |
|---|---|
| `migrator` | Owns all schemas; used only by `server migrate` |
| `app` | DML only; no DDL; no `BYPASSRLS`; `INSERT`/`SELECT` only on `audit.events` |
| `backup` | Replication role for WAL-G |

### 5.4 Tenant isolation

Defense in depth on top of application checks:

- Row Level Security enabled and forced on every tenant table.
- Policy: `org_id = current_setting('app.org_id')::uuid`.
- `kernel::db::tenant_tx(org_id)` opens a transaction and runs `SET LOCAL app.org_id`, so the setting cannot leak across pooled connections.

### 5.5 Migrations

- Files are named `<UTC timestamp>_<module>_<name>.sql`, so versions are unique across modules.
- All module migrators share `_sqlx_migrations` with `set_ignore_missing(true)`.
- Zero-downtime rule: expand → deploy → contract. No destructive change in the same release that stops using a column.

---

## 6. Feature Specification

### 6.1 Identity

**Account model.** Every user gets a personal organization at signup. B2C and B2B products then share one code path.

**Sign-up / sign-in methods** (each behind a feature flag):

| Method | Notes |
|---|---|
| Passkey | Primary method. Discoverable credentials, user verification required |
| Email + password | Argon2id; NIST 800-63B-4 rules (below) |
| Magic link | Single-use, 15 min TTL, bound to the requesting browser via cookie |
| OAuth / OIDC | One generic OIDC adapter (`openidconnect`), Google enabled at launch; Apple and Microsoft added by configuration; PKCE + `state` + `nonce`; link to existing accounts only after email ownership proof |

**Password policy (NIST SP 800-63B-4).**

- Minimum 15 characters when the password is the only factor, 8 when MFA is enrolled. Maximum at least 64.
- No composition rules, no periodic rotation, no hints, no security questions.
- Blocklist check against Have I Been Pwned using the k-anonymity range API (only a 5-char SHA-1 prefix leaves the server), plus a local list of context words (product name, user's email).
- Argon2id with parameters above the OWASP floor (m=19 MiB, t=2, p=1). Start at m=64 MiB, t=3, p=1, tuned so a hash takes about 50 ms on the target VPS. A server-side pepper is held in `vault`.
- Hashing runs in `spawn_blocking` behind a semaphore sized to CPU cores, so login floods cannot starve the runtime.
- Hash parameters are stored in the PHC string; logins with outdated parameters rehash transparently.

**MFA.** TOTP (RFC 6238), passkeys as second factor, and 10 single-use recovery codes stored hashed. Roles can require MFA. Admin roles require device-bound passkeys verified by attestation, because synced passkeys inherit the security of the sync provider (arXiv:2501.07380; Unit 42 "Pass the Passkey").

**Sessions.**

- 256-bit random opaque token in cookie `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`).
- Native apps get the same token as `Authorization: Bearer ss_<token>`: they ask for it with `x-session-transport: bearer`, and the server honours that only for requests without `Origin` and `Sec-Fetch-Site`, so browsers always get the `HttpOnly` cookie. Without cookies there is nothing for CSRF to abuse; the CSRF guard ignores those requests.
- Ceremonies bound to the requesting browser by a cookie (sign-up confirmation, magic link, OIDC) return the binding in the body to native clients, which send it back in `x-client-binding`; the header is ignored on browser requests. Android passkeys add `android:apk-key-hash:` origins from `IDENTITY_ANDROID_APK_KEY_HASHES`.
- The database stores only `SHA-256(token)`; resolved sessions are cached in `moka` for 30 s and invalidated by `NOTIFY` on revoke.
- Idle timeout 7 days, absolute timeout 30 days, both configurable.
- The token rotates on login, MFA step-up and permission changes.
- Users can list and revoke devices; a password reset revokes all sessions.
- `RecentAuth` extractor: sensitive actions (email change, MFA removal, deletion, API key creation, billing changes) require re-authentication within 10 minutes.
- Device Bound Session Credentials (W3C, Chrome 146+): registration and refresh endpoints bind sessions to a device key. Browsers without support fall back to the normal cookie.

**API keys.** Format `<prefix>_<env>_<random>` (e.g. `sk_live_…`). Stored hashed; scoped to an org and a permission subset; optional expiry; last-used tracking. There are no JWTs anywhere: opaque tokens plus cache are as fast and revocable instantly.

**Abuse protection.**

- Uniform responses and constant-time paths for login, signup and reset, so accounts cannot be enumerated.
- Progressive delays per account and per IP; temporary lockout notifies the user by email.
- Adaptive Cloudflare Turnstile: off by default, required on signup and reset only after the rate limiter flags an IP or account.

### 6.2 Tenancy and RBAC

- Organizations, memberships, invitations (email token, 7 day TTL).
- Roles are per organization. Built-in roles: `owner`, `admin`, `member`, `billing`. Custom roles are composed from permissions.
- Permissions are static strings declared by modules (`billing.manage`, `members.invite`), collected at startup into a dense index and stored per role as a bitset. A permission check is one bit test.
- Platform-level `superadmin` is separate from org roles, requires a device-bound passkey, and is only reachable through Cloudflare Access (see §8.3).
- Ownership transfer and last-owner protection.

### 6.3 Billing (Paddle Billing)

Paddle is the Merchant of Record: it handles VAT/sales tax, invoicing, PCI scope and payment methods.

- One Paddle customer per organization.
- Checkout runs client-side with Paddle.js; `custom_data.org_id` links the transaction. The backend never touches card data.
- Webhooks:
  - Verify the `Paddle-Signature` HMAC-SHA256 over `ts:raw_body`, with a 5 minute timestamp tolerance and constant-time comparison.
  - Persist `event_id` with a unique constraint (idempotency), answer `200` immediately, and process in a job.
  - Out-of-order safe: apply an event only if its `occurred_at` is newer than the stored state.
- Nightly reconciliation job compares local subscriptions with the Paddle API.
- `plans.toml` maps Paddle price ids to entitlements (feature flags + numeric limits). `RequireEntitlement<F>` checks the cached entitlement set of the org.
- Customer portal links are generated via the Paddle API (payment method, invoices, cancellation).
- EU Data Act: cancellation is always possible from the portal, with no switching fees.
- Sandbox and live environments selected by config.

### 6.4 Mail (Resend)

- `Mailer` trait with two implementations: `Resend` (HTTPS API) and `Log` (development and tests).
- Templates use `askama` (compile-time checked HTML + text) with per-locale variants.
- Every send is a job: retries with backoff, and an idempotency key per message. Resend validation errors (400, 422) are logged and not retried.
- Webhooks verify Svix signatures (`svix-id`, `svix-timestamp`, `svix-signature`). Bounces and complaints feed `mail.suppressions`.
- Transactional mail only by default. Marketing mail requires a recorded consent and carries a one-click unsubscribe (RFC 8058).
- Data minimization: only the recipient address and rendered content are sent; no internal ids in tags.
- Resend stores data in the US (SCCs + EU-US DPF). The DPF is under appeal at the CJEU, so the trait boundary keeps an EU provider a drop-in replacement. A Transfer Impact Assessment template is provided in `docs/`.

### 6.5 Privacy

**Consent.** Records hold purpose, policy version, state (given or withdrawn), source, timestamp and GPC flag. They are versioned per purpose so changing rules (EU Digital Omnibus, still in negotiation) need no migration.

**Global Privacy Control.** `Sec-GPC: 1` is honored as an opt-out of sale/sharing and recorded. This is mandatory in 12 US states.

**Data subject requests.**

- Export (GDPR Art. 15/20, CCPA right to know): each module's `PersonalData::export` contributes JSON. The result is a ZIP delivered through a single-use download link.
- Organization export (EU Data Act switching): all org data in documented, machine-readable JSON with a published schema.
- Erasure (GDPR Art. 17): 14 day grace period, then every module's `erase`, crypto-shredding (§7.3), Resend suppression, and anonymization of the Paddle customer. Financial records Paddle must keep by law are documented as a retention exception.
- Rectification and restriction through the regular profile API.

**Retention.** Each `DataDeclaration` sets a retention period. A scheduled job enforces it. Defaults:

| Data | Retention |
|---|---|
| Sessions | 30 days after expiry |
| IP addresses | Truncated after 7 days |
| Audit events | 1 year |
| Jobs | 14 days |

**Records of Processing (GDPR Art. 30).** `server ropa` prints a RoPA document generated from module declarations (category, purpose, legal basis, retention, processors).

**Logs.** No personal data: user and org ids only; IPs are truncated before logging.

### 6.6 Audit

- Append-only `audit.events`: actor, org, action, target, IP prefix, user agent hash, timestamp.
- The `app` role cannot `UPDATE` or `DELETE` audit rows.
- Security alerts (new device login, MFA disabled, API key created, role escalation) notify the user by email and raise a metric for alerting.
- Timestamps and severity support NIS2 incident reporting (24 h early warning / 72 h notification) when the operator is in scope.

---

## 7. Security

### 7.1 Threat model summary

| Asset | Main threats | Controls |
|---|---|---|
| Accounts | Credential stuffing, phishing, session theft | Passkeys, MFA, rate limits, HIBP, DBSC, short cookie scope |
| Tenant data | Broken access control (OWASP A01) | Permission extractors + forced RLS |
| Secrets | Leakage via repo, logs, images | Docker secrets, no secrets in env or images, log scrubbing |
| Build pipeline | Supply-chain compromise (OWASP A03) | §7.4 |
| Origin server | Direct exposure, lateral movement | No inbound ports, tunnel-only, egress allowlist |
| Billing state | Forged webhooks, replay | HMAC verification, timestamp tolerance, idempotency |

### 7.2 OWASP Top 10:2025 mapping

| Category | Control |
|---|---|
| A01 Broken Access Control (incl. SSRF) | `RequirePermission`, RLS, no user-controlled outbound URLs; outbound client restricted to an allowlist of hosts |
| A02 Security Misconfiguration | Typed config validated at startup; `APP_ENV=production` refuses debug, missing secrets or weak parameters |
| A03 Software Supply Chain Failures | §7.4 |
| A04 Cryptographic Failures | AES-256-GCM, HMAC-SHA256, Argon2id; TLS 1.3 + PQ hybrid at edge and outbound |
| A05 Injection | SQLx bound parameters only; askama auto-escaping |
| A06 Insecure Design | This plan; threat model reviewed per module |
| A07 Authentication Failures | §6.1 |
| A08 Software or Data Integrity Failures | Signed images, signed webhooks, migrations checksummed by SQLx |
| A09 Logging & Alerting Failures | Structured logs, audit log, security alerts, metrics alerts |
| A10 Mishandling of Exceptional Conditions | Fail-closed extractors, panic catcher, no `unwrap` lint, explicit timeouts on every I/O |

### 7.3 Encryption and crypto-shredding

- Master key (KEK): 256-bit, provided as a Docker secret file, never in the database. Rotation is supported through key versions.
- Each user has a data key (DEK) in the `vault` database, wrapped by the KEK.
- PII columns (email, name, phone, OAuth subject) are encrypted with the user's DEK using AES-256-GCM. The associated data is `table:column:row_id`, so ciphertexts cannot be swapped between rows.
- Email lookup uses a blind index, `HMAC-SHA256(normalized_email)`, with a separate key.
- Erasure deletes the DEK, making every copy of that user's data unreadable, including backups. `vault` backups have a 7 day retention, while the main database keeps 30 days. Erasure therefore reaches all backups within 7 days, which is documented in the privacy policy.
- Decrypted DEKs are cached in memory for 5 minutes at most. `shred` sends a `NOTIFY` so every replica evicts the key at once.

### 7.4 Supply chain

Driven by OWASP A03:2025 and the August 2026 `arrayref` / `proc-macro1` crates.io compromise, where a typosquatted dependency ran malware at build time.

- Minimal dependency list; new crates need a justification in the PR.
- `Cargo.lock` committed; all builds use `--locked`.
- `cargo-deny`: advisories, licenses, banned crates, duplicate versions, allowed registries (crates.io only), no git dependencies.
- `cargo-audit` on every PR and nightly.
- `cargo-vet`: imported audits from trusted organizations; unaudited crates block merges.
- Dependencies are fetched once (`cargo fetch`), then the build runs without network.
- SBOM in CycloneDX (`cargo-cyclonedx`) attached to every release; this also covers Cyber Resilience Act expectations if clients or SDKs are ever distributed.
- Docker base images pinned by digest; images signed with `cosign`; the VPS deploys by digest only.
- GitHub Actions pinned by commit SHA, minimal `permissions:`, linted with `zizmor`.
- `security.txt` and a vulnerability disclosure policy in `docs/`.

### 7.5 HTTP hardening

- `Cache-Control: no-store` on authenticated responses.
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and a restrictive CSP on any HTML (emails, download pages).
- `X-Robots-Tag: noindex, nofollow, noarchive` on every response; the API is never indexed.
- HSTS with preload, set at Cloudflare.
- Strict JSON parsing: unknown fields rejected on input DTOs.
- Upload endpoints (if a product adds them) stream with size limits and content sniffing.

---

## 8. Infrastructure

### 8.1 Host (Debian 13)

- `nftables` (`deploy/host/nftables.conf`): drop all inbound traffic. The VPS has no public port, SSH included. The ruleset lives in its own table so Docker's rules stay intact.
- Admin SSH goes through the tunnel (`ssh.example.com` → `host.docker.internal:22`) behind Cloudflare Access with hardware-key MFA; nftables accepts port 22 only from Docker networks. The provider's web console is the break-glass path.
- Egress control by network isolation instead of an IP allowlist (Paddle, Resend and Cloudflare sit behind CDNs whose IPs change):
  - `postgres` and `migrate` run with `network_mode: none`.
  - `app` reaches the internet only through the shared outbound HTTP client, which refuses any host not in its configured allowlist (added with the first outbound integration in phase 3).
- `unattended-upgrades` for security updates; kernel live patching where the provider allows it.
- sysctl hardening; swap disabled or `vm.swappiness=1`; huge pages for PostgreSQL.
- Disk encryption at rest if the provider supports it.

### 8.2 Containers (`deploy/compose.yaml`)

| Service | Image | Notes |
|---|---|---|
| `app` ×2 | `gcr.io/distroless/cc-debian13` + static binary | non-root, `read_only`, `cap_drop: ALL`, `no-new-privileges`, CPU/memory limits |
| `migrate` | same image, `server migrate` | one-shot, runs before `app`, uses `migrator` role |
| `postgres` | `postgres:18` (Debian trixie) | `network_mode: none`, TCP disabled, Unix socket shared with `app` via volume, `scram-sha-256` even for local connections, data checksums |
| `vault-db` | `postgres:18` | separate instance for key material, separate backup retention (phase 5) |
| `cloudflared` ×2 | `cloudflare/cloudflared` | QUIC, locally managed tunnel, credentials as Docker secret, ingress rules versioned in `deploy/cloudflared/config.yaml` |
| `backup` | WAL-G | continuous WAL archiving + nightly base backup to R2, client-side encrypted (phase 5) |

Secrets are files in `deploy/secrets/` (directory `0700`, root-owned), generated by `deploy/secrets.sh` and mounted at `/run/secrets`. Nothing sensitive goes in environment variables; production refuses to start otherwise.

### 8.3 Cloudflare

- Tunnel ingress routes only to `app:8080`. No WARP routing or private network routes, since attackers abuse those for lateral movement.
- Frontend served from the same VPS by its own compose stack and tunnel on `app.example.com` ([`frontend-boilerplate`](https://github.com/acpdk/frontend-boilerplate)). Its Caddy joins the `backend_edge` network and proxies `/api/*` to `app:8080`, so browsers stay same-origin and no API hostname is exposed for them.
- Tunnel ingress rules:
  - `api.example.com` → `app`, API keys only, no cookies (enabled when third-party API access is needed)
  - `admin.example.com` → `app` behind Cloudflare Access. The app verifies the `Cf-Access-Jwt-Assertion` header on admin routes.
- WAF managed rules, bot fight mode, and rate limiting rules at the edge as the first layer; the app's own limits are the second layer.
- TLS 1.3 only at the edge; post-quantum key exchange is on by default.
- Cache rules: cache only explicitly public `GET` routes; bypass on cookie.

### 8.4 Backups and recovery

- Point-in-time recovery from WAL-G (RPO ≤ 1 min, RTO ≤ 1 h target).
- Backups go to Cloudflare R2 buckets created with EU jurisdiction, so data never leaves the EU.
- Retention: main database 30 days, `vault` 7 days.
- Automated monthly restore test into a scratch container, with an integrity query suite.

### 8.5 Deployment

1. CI builds, tests, scans, signs and pushes the image to GHCR.
2. The deploy job connects through Cloudflare Access, pulls by digest, verifies the signature, runs `migrate`, then restarts the `app` replicas one at a time.
3. Graceful shutdown: stop accepting work, drain in-flight requests and jobs (30 s), then exit.
4. Rollback means redeploying the previous digest. Expand/contract migrations keep the previous version compatible.

---

## 9. Performance and Latency

### 9.1 Budget

| Leg | Target |
|---|---|
| Browser → Cloudflare edge | Network bound; HTTP/3, 0-RTT disabled for unsafe methods |
| Edge → tunnel → VPS | EU VPS, edge PoP close to it; QUIC tunnel, persistent HTTP/2 to origin |
| Origin, cached read | p99 < 1 ms |
| Origin, one DB round trip | p99 < 10 ms |

### 9.2 Network and edge

- Serve the API on the same origin as the frontend (`/api`), so browsers send no CORS preflight. This saves a full round trip per request. The frontend's Caddy, on the same VPS, proxies `/api/*` to `app` over the private `edge` network: one hop, no extra tunnel round trip.
- Compression (Brotli/Zstd) happens at the edge, not in the app.
- `ETag` + `If-None-Match` → `304` on read endpoints.

### 9.3 Application

- Release profile: `lto = "fat"`, `codegen-units = 1`, unwinding panics kept so a handler panic becomes a 500 instead of a crash, `opt-level = 3`, `target-cpu` set to the VPS microarchitecture.
- `mimalloc` global allocator.
- Hot path without I/O: session, permissions bitset and entitlements served from `moka`, invalidated via `LISTEN/NOTIFY`.
- CPU-heavy work (Argon2, ZIP export, crypto bulk) in `spawn_blocking`, behind semaphores.
- Side effects (mail, webhooks, exports, audit fan-out) go to jobs, never inline in the request.
- Load shedding before saturation, so latency stays flat under overload instead of queueing.

### 9.4 Database

- Unix socket between `app` and `postgres` (no TCP stack).
- Pool size about 2–4 × CPU cores, and statement cache enabled.
- PostgreSQL 18 asynchronous I/O (`io_method`) enabled; `shared_buffers`, `work_mem` and `effective_cache_size` tuned to VPS RAM in `deploy/postgres/postgresql.conf`.
- `uuidv7()` keys for append-friendly B-trees.
- Keyset (cursor) pagination only; `OFFSET` is forbidden in reviews.
- Batch reads with `= ANY($1)`; no N+1 patterns.
- `pg_stat_statements` enabled; slow query threshold logged.
- PgBouncer (transaction mode) introduced only when app instances × pool size approaches `max_connections`.

### 9.5 API design for clients

- OpenAPI 3.1 generated from code with `utoipa`. A typed TypeScript client is generated in CI, so frontends break at compile time on contract changes.
- Versioned under `/api/v1`. Additive changes only within a version; deprecations announced via `Deprecation` and `Sunset` headers.
- Errors: RFC 9457 problem details with stable `type` URIs.
- Pagination: `?cursor=&limit=`, with `next_cursor` in the response.
- Partial responses with `?fields=` and related data with `?include=`, to avoid extra round trips.
- Aggregated endpoints per screen when a view needs several resources (e.g. `GET /api/v1/me` returns user, org, role, entitlements).
- `Idempotency-Key` header on every non-idempotent `POST`.
- `RateLimit` and `RateLimit-Policy` response headers.
- Server-Sent Events at `/api/v1/events` for realtime updates (subscription changed, export ready), fed by `LISTEN/NOTIFY`.

### 9.6 Scaling path

1. Vertical: larger VPS. Most products never need more.
2. Horizontal: more `app` replicas; `cloudflared` balances across them. Add Valkey for shared rate limits and cache invalidation.
3. PostgreSQL read replica for heavy read endpoints and exports.
4. Extract a hot module into its own service. Event boundaries already exist, so only transport changes.

### 9.7 Measurement

- Per-route latency histograms (p50/p95/p99) on an internal `/metrics` endpoint.
- `oha` load test in CI against a seeded database, with a latency budget that fails the build on regression.
- `criterion` benchmarks for hashing, crypto, permission checks and serialization.

---

## 10. Compliance Matrix

| Requirement | Source | Implementation |
|---|---|---|
| Lawful basis, consent records | GDPR Art. 6–7 | `privacy.consents` |
| Access and portability | GDPR Art. 15, 20; CCPA; LGPD Art. 18 | `PersonalData::export` |
| Erasure | GDPR Art. 17; CCPA | Module `erase` + crypto-shredding |
| Records of processing | GDPR Art. 30 | `server ropa` (generated from module declarations) |
| Privacy by design and default | GDPR Art. 25 | Encryption, minimization, retention jobs |
| Security of processing | GDPR Art. 32 | §7 |
| Breach notification within 72 h | GDPR Art. 33–34; NIS2 | Audit log, alerts, runbook |
| Processor contracts and transfers | GDPR Art. 28, 44–49 | DPAs with Paddle and Resend; TIA template |
| Opt-out preference signals | CCPA/CPRA + 11 other US states | `Sec-GPC` handling |
| Cloud switching and data export | EU Data Act (since 12 Sep 2025; switching fees banned from 12 Jan 2027) | Org export, cancel-anytime |
| Vulnerability reporting | Cyber Resilience Act (reporting since 11 Sep 2026; pure SaaS likely out of scope) | `security.txt`, disclosure policy, SBOM |
| Authentication assurance | NIST SP 800-63B-4 | §6.1 |
| Payments, tax, PCI | — | Paddle as Merchant of Record |

Legal texts (privacy policy, terms, DPA with customers, TIA) require review by counsel. The boilerplate provides templates and the technical controls, not legal advice.

---

## 11. Testing and CI

| Layer | Tooling | Gate |
|---|---|---|
| Format and lint | `rustfmt`, `clippy -D warnings` | PR |
| Unit | `cargo test` | PR |
| Integration | `sqlx::test` (isolated DB per test) + `oneshot` HTTP tests | PR |
| Property | `proptest` for parsers and newtypes | PR |
| Fuzz | `cargo-fuzz` on webhook signature parsing and input DTOs | nightly |
| Security | `cargo-deny`, `cargo-audit`, `cargo-vet`, `cargo-machete`, `zizmor` | PR |
| Contract | OpenAPI diff against `main` (breaking change → fail) | PR |
| Performance | `oha` budget, `criterion` | PR (budget), nightly (bench) |
| Release | SBOM, cosign signature | tag |

Critical flows have end-to-end tests: signup → verify → login → MFA → checkout webhook → entitlement → export → erasure.

---

## 12. Delivery Phases

Each phase ends with green CI and a tagged release.

### Phase 1 — Foundation
- Workspace, toolchain, lints, release profile, `deny.toml`, cargo-vet
- `kernel`: config, `AppError`, `AppState`, `Module` trait, DB helpers, `tenant_tx`, middleware stack, jobs and events, health endpoints, metrics, tracing
- `server` with `serve` and `migrate` subcommands
- `deploy/`: compose, cloudflared, PostgreSQL config, host scripts
- CI pipeline (all PR gates)

Exit: `docker compose up` serves `/livez` through the tunnel; a sample job runs end to end.

Status: done. Verified locally: 29 tests (including RLS isolation and job queue end to end), clippy pedantic clean, cargo-deny/audit/vet and zizmor clean, production compose stack healthy with 2 replicas. The tunnel itself needs real Cloudflare credentials and is verified on the first VPS deploy.

### Phase 2 — Identity and tenancy
- Users, password auth, email verification, reset, sessions, device management
- TOTP, recovery codes, passkeys, `RecentAuth`
- Organizations, memberships, invitations, roles, permission bitsets, RLS
- API keys
- `Log` mailer for tests

Exit: full auth flow tests pass; RLS proven by a cross-tenant access test.

Status: done. 69 tests across the workspace, and every module test runs under the restricted `app` role, so grants and RLS are exercised. Implementation notes:
- Kernel gained `Env` for module settings, a typed service registry (`Module::init`), the permission registry (`Module::permissions`, `u128` bitsets), `RateLimiter`, the mail queue (`kernel.send_mail` job, log mailer outside production), `Outbound` with a host allowlist, and `kernel.current_org()` / `kernel.current_user_id()` SQL helpers. A pooled connection returns `''` for a tenant setting it has seen before, so policies must use these helpers.
- Session and membership caches live 10 s per replica and are invalidated locally on change. A revoked session keeps working for up to 10 s on other replicas. Cross-replica invalidation through `LISTEN/NOTIFY` arrives with the Valkey step of §9.6.
- Second factor: a confirmed TOTP makes password logins AAL1 until a code or recovery code is entered. Passkey sign-in is AAL2 on its own. Organizations can require AAL2 (`require_mfa`).
- API keys have the form `sk_<org>_<secret>`; the embedded org id lets RLS scope the lookup before authentication.
- Deferred: device-bound passkey attestation for admin roles (phase 6), lockout notification email (phase 3, with templates), TOTP secret encryption (phase 5), OpenAPI annotations (phase 6).
- Production refuses to start without a real mailer, so the first production deploy follows phase 3.
- `RUSTSEC-2023-0071` (`rsa`, pulled in by `webauthn-rs`) was ignored with a recorded reason, since only public-key verification is used and the Marvin attack targets private-key operations. The ignore was lifted when webauthn-rs 0.6.3 moved to the fixed rsa 0.10.0.

### Phase 3 — Mail
- Resend mailer, askama templates, locales, suppression list, Svix webhooks

Exit: verification and security-alert emails delivered in staging; bounce updates suppression.

Status: done locally (80 tests); staging delivery needs a real Resend key and verified domain. Implementation notes:
- Every email uses one shared layout (`kernel::mail::Notice` rendered by an askama template into HTML and plain text), so modules write typed content, not templates. Products that need bespoke designs can render their own `Message`.
- Locales `en` and `es`. Users get a locale at signup (body field or `Accept-Language`) and can change it through `PATCH /me`. Each module keeps a typed catalog (`identity::emails::Email`), so a missing translation is a compile error rather than a blank email.
- Each message carries a UUIDv7 id sent as Resend's `Idempotency-Key` (valid 24 h), so job retries never send duplicates.
- Suppressions store SHA-256 of the normalized address, not the address itself. They come from permanent bounces, complaints and `email.suppressed` events. Suppressed recipients are skipped before any call to Resend.
- Webhooks are verified with the Svix scheme (`svix-id.svix-timestamp.body`, HMAC-SHA256, 5 minute tolerance). Replays are dropped by event id, kept 30 days.
- Ten failed sign-ins from one network lock that address for that network for 15 minutes. Fifty across all networks require Turnstile and send one warning email.
- Production requires `RESEND_API_KEY_FILE`, `RESEND_WEBHOOK_SECRET_FILE` and `MAIL_FROM`. Point the Resend webhook at `https://app.example.com/api/v1/webhooks/resend`.
- Deferred: a per-message delivery log (`mail.messages`) and RFC 8058 one-click unsubscribe, both with marketing consent in phase 5.
- `RUSTSEC-2026-0374` (`basic-toml`, unmaintained) is reported as a warning only. It is a build-time dependency of `askama_derive` and does not reach the binary.

### Phase 4 — Billing
- Paddle customers, webhook ingestion, subscription state machine, reconciliation, `plans.toml`, `RequireEntitlement`, portal links

Exit: sandbox checkout grants entitlements; replayed and out-of-order webhooks are handled.

Status: done locally (93 tests); the sandbox checkout needs a Paddle sandbox account. Implementation notes:
- The frontend opens Paddle.js with `customData: { org_id }`, taken from `GET /orgs/{org_id}/billing` (`checkout.custom_data`, plus `checkout.customer_id` once one exists). Paddle copies it to the subscription, and that is how webhooks find the organization. Subscriptions created outside this flow have no `org_id` and are ignored with a warning.
- Webhooks verify `Paddle-Signature` (`ts:body`, HMAC-SHA256 hex, any `h1` during secret rotation). Tolerance is 60 s instead of the SDK's 5 s to absorb clock skew; replays are still rejected by `event_id`. Events are stored and applied by a job, so the endpoint answers immediately.
- A state is applied only if it is newer than the stored one (`source_updated_at`), so out-of-order and replayed events are harmless. A subscription id can never change organization.
- Nightly reconciliation pages through `GET /subscriptions` and applies the same logic.
- Entitlements are the free plan plus every active, trialing or past-due subscription item mapped through `plans.toml`. Features are merged and limits take the highest value. Products call `billing::entitlements(&state, org_id).await?.require("feature")?` or `.require_below("limit", used)?`, which answer `402 /problems/upgrade-required`.
- Deleting an organization cancels its Paddle subscriptions immediately and removes local billing rows.
- Billing tables carry `org_id` without a foreign key, so organization deletion never blocks on billing and the cleanup job can still read the rows under RLS.
- Not exercised against real Paddle: portal sessions, reconciliation paging and cancellation calls. They need sandbox credentials.

### Phase 5 — Privacy and audit
- Field encryption, `vault`, blind index, crypto-shredding
- Consents, GPC, user and org export, erasure with grace period, retention jobs, RoPA
- Audit log and security alerts
- `vault-db`, WAL-G backups to R2 (EU jurisdiction), restore drill, `server ropa`

Exit: erasure test proves data unreadable after DEK deletion; export contains every declared category.

Status: done (107 tests). The backup and restore drill was run end to end locally with WAL-G file storage. R2 needs real credentials. Implementation notes:
- `kernel::Vault`: one AES-256-GCM data key per user or organization, wrapped by `APP_MASTER_KEY` and stored in the separate `vault` database (`_vault_migrations`). Ciphertexts are bound to `context:subject`, and lookups use an HMAC blind index keyed by `APP_BLIND_INDEX_KEY`. `shred` deletes the key. In development and tests the vault lives in the main database.
- Encrypted at rest:
  - user email and name, and TOTP secrets, with the user's key;
  - invitation emails, with the organization's key;
  - export files, with the subject's key.
  Mail suppressions and email lookups use the blind index. Delivered job payloads are cleared.
- `kernel.audit_log` is append-only for the app role. Rows can only be removed through the `kernel.prune_audit_log` security-definer function (365 days by default). RLS shows users their own events and organizations theirs.
- Security alerts: sign-ins from a network prefix never seen before for that account, plus the existing password, MFA and passkey notices.
- Every module declares a `PersonalData` handler (`declaration`, `export`, `erase`, `check_erasure`). `server ropa` prints the record of processing from those declarations.
- Privacy module:
  - Consents per purpose (`PRIVACY_PURPOSES`), with Global Privacy Control withdrawing `PRIVACY_GPC_PURPOSES`.
  - User and organization exports, kept encrypted for 7 days.
  - Erasure after a 14 day grace period, cancellable. It runs the handlers in reverse module order, then shreds the key.
  - Erasure is refused while the user is the only owner of a shared organization.
- Audit module: `/me/security-log` and `/orgs/{org_id}/audit-log` (`audit.view`).
- Backups:
  - Postgres keeps `network_mode: none` and copies WAL to a shared volume.
  - The `backup` and `vault-backup` sidecars push it with WAL-G, encrypted with libsodium, and take a daily base backup.
  - Retention is 30 and 7 base backups. `restore-check.sh` restores the latest backup into a scratch directory and runs a query.
- WAL-G v3.0.10 is pinned by checksum. Bump it only to releases older than two weeks.
- Key custody: losing `master_key` makes every encrypted field unreadable, and losing `backup_encryption_key` makes every backup unreadable. Keep both offline.

### Phase 6 — Hardening and developer experience
- OAuth providers, magic links, DBSC, Turnstile
- Fuzzing, load-test budget, restore drill automation
- OpenAPI → TypeScript client pipeline
- `modules/_template` and `docs/` guides: create a module, upgrade from upstream, deploy, incident runbook, legal templates

Exit: a new example module is added in `app/` in under 30 minutes using only the guide.

Status: done (128 tests). Implementation notes:
- Magic links are single-use, last 15 minutes and are bound to the requesting browser by a `__Host-magic` cookie.
- OIDC:
  - Generic client configured by `IDENTITY_OIDC_PROVIDERS`, with a Google preset.
  - Uses PKCE S256, `state`, `nonce` and a `__Host-oidc` browser binding.
  - ID token claims (`iss`, `aud`, `exp`, `nonce`) are validated on the token returned by the token endpoint over TLS (OIDC Core 3.1.3.7).
  - Accounts auto-link only for providers marked as verifying email; others link from settings after re-authentication.
- Turnstile becomes mandatory once an IP passes half of a rate limit (`x-turnstile-token` header). Verification fails closed.
- Device-bound admins: a passkey sign-in whose authenticator reports it cannot be synced (backup-eligible flag off) yields `aal = 3`. Organizations can set `require_device_bound_admins`. Without authenticator attestation this relies on the signed authenticator flags, not on a verified device model.
- OpenAPI 3.1:
  - Generated by utoipa-axum, so a route and its documentation are declared once.
  - Served at `/api/v1/openapi.json` and committed as `openapi.json`.
  - CI fails when the committed file is stale and checks that `openapi-typescript` generates types from it.
  - Breaking-change detection against `main` is left for when a stable API exists.
- Property tests (proptest) replace a nightly cargo-fuzz setup. They run on every pull request and in the merge queue, against every parser and verifier that reads external input.
- Latency budget: the `performance` CI job runs `scripts/latency-budget.sh` (oha, 50 connections, p99 at most 20 ms on shared runners). Local release measurement on 4 vCPU, with load generator, server and Postgres on the same host:

  | Route | 1 connection p99 | 50 connections p99 | Throughput at 50 connections |
  |---|---|---|---|
  | `/livez` | 0.10 ms | 1.5 ms | 130k req/s |
  | `/readyz` (DB) | 0.53 ms | 5.9 ms | 15.6k req/s |
  | `/api/v1/me` (session, DB, decryption) | 0.79 ms | 7.0 ms | 11k req/s |
- `modules/_template` is a complete module compiled and tested by CI. The guides live in `docs/`: modules, upgrading, deployment, incident response and legal outlines. `docs/security-policy.md` and `.well-known/security.txt` are templates to fill in; the root `SECURITY.md` is the policy of the template itself.
- DBSC is deferred. The W3C draft changed its headers and JWT format between origin trials in 2025-2026, and it cannot be verified without a Chrome build that supports it. Revisit when the specification reaches Candidate Recommendation; sessions already rotate, expire and alert on new networks.

---

## 13. Decisions

| Topic | Decision |
|---|---|
| Hosting region | VPS in the EU with an EU-owned provider (Hetzner, OVHcloud or Scaleway); backups in R2 with EU jurisdiction |
| Personal data at rest | Per-user data keys in `vault`, crypto-shredding, `vault` backups kept 7 days |
| Account model | Personal organization per user |
| API origin | Browsers use same-origin `/api`; `api.example.com` reserved for API-key clients |
| Frontend hosting | Same VPS, own compose stack and tunnel; Caddy proxies `/api` to `app` over `backend_edge` |
| Social login | Generic OIDC adapter, Google at launch |
| Email | Resend under SCCs + DPF behind the `Mailer` trait |
| Bot protection | Adaptive Turnstile, off until rate limits trigger |

## 14. References

- OWASP Top 10:2025 — https://owasp.org/Top10/2025/
- NIST SP 800-63B-4 — https://csrc.nist.gov/pubs/sp/800/63/B/4/final
- OWASP Password Storage Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Büttner & Gruschka, Device-Bound vs. Synced Credentials (arXiv:2501.07380) — https://arxiv.org/abs/2501.07380
- Analysis of Attack Vectors Against FIDO2 (arXiv:2604.20826) — https://arxiv.org/abs/2604.20826
- Unit 42, Pass the Passkey — https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/
- Rust Blog, Supply chain attack on arrayref — https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/
- Device Bound Session Credentials — https://w3c.github.io/webappsec-dbsc/
- Cloudflare post-quantum support — https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- EDPB Annual Report 2025 — https://www.edpb.europa.eu/system/files/2026-05/edpb-annual-report-2025_en.pdf
- EU Digital Omnibus — https://digital-strategy.ec.europa.eu/en/faqs/digital-package
- EU Data Act switching rules — https://www.dlapiper.com/en-es/insights/publications/2025/07/understanding-switching-termination-rights-under-the-data-act
- Cyber Resilience Act reporting — https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- Resend GDPR and regions — https://resend.com/security/gdpr
- Paddle webhook signature verification — https://developer.paddle.com/webhooks/signature-verification
