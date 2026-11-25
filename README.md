# Backend Boilerplate

Rust foundation for subscription SaaS backends: modular monolith on Axum and PostgreSQL 18, deployed with Docker behind Cloudflare Tunnel. Design and roadmap: [PLAN.md](PLAN.md).

## Layout

| Path | Purpose |
|---|---|
| `crates/kernel` | Config, errors, `Module` trait, job queue and events, HTTP stack, database helpers |
| `modules/` | Core modules, added from phase 2 (identity, tenancy, billing, mail, privacy, audit) |
| `app/` | Product code. Upstream never touches it |
| `server/` | Binary: `serve` and `migrate` |
| `deploy/` | Compose stack, PostgreSQL, cloudflared, host hardening |

## Development

Requirements: Rust (pinned by `rust-toolchain.toml`), Docker, `sqlx-cli`.

```sh
docker run -d --name pg -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:18
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/dev
export APP_ENV=development APP_PUBLIC_ORIGIN=http://localhost:8080 APP_DATABASE_URL=$DATABASE_URL APP_LOG_FORMAT=pretty
sqlx database create
cargo run -p server -- migrate
cargo run -p server
```

Checks run by CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo sqlx prepare --workspace --check
cargo deny check && cargo audit && cargo vet
```

After changing a query, run `cargo sqlx prepare --workspace` and commit `.sqlx/`.

## Adding a module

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

Register it in `app/src/lib.rs`. Migration files are named `<UTC timestamp>_<module>_<name>.sql`, create their own schema and grant the `app` role only what it needs. Routes are served under `/api/v1`.

## Deployment

On a fresh Debian 13 VPS in the EU:

```sh
sudo deploy/host/bootstrap.sh
cloudflared tunnel create backend
deploy/secrets.sh
cp ~/.cloudflared/<tunnel-id>.json deploy/secrets/cloudflared_credentials.json
cp deploy/.env.example deploy/.env
docker compose -f deploy/compose.yaml --env-file deploy/.env up -d --wait
```

Before the first start, edit `deploy/cloudflared/config.yaml` (tunnel id, hostnames, Access team and audience tags) and size `deploy/postgres/postgresql.conf` to the VPS memory.
