use std::sync::Arc;

use sqlx::PgPool;

use crate::{AppState, Config, JobSpec, Jobs};

pub const PUBLIC_ORIGIN: &str = "https://app.example.com";

#[must_use]
pub fn config() -> Config {
    Config::from_source(|key| match key {
        "APP_ENV" => Some("test".into()),
        "APP_PUBLIC_ORIGIN" => Some(PUBLIC_ORIGIN.into()),
        "APP_DATABASE_URL" => Some("postgres://localhost/test".into()),
        "APP_JOB_CONCURRENCY" => Some("4".into()),
        _ => None,
    })
    .unwrap_or_else(|error| unreachable!("test config is valid: {error}"))
}

pub fn state(db: PgPool, jobs: impl IntoIterator<Item = JobSpec>) -> AppState {
    let jobs = Jobs::new(jobs).unwrap_or_else(|error| unreachable!("test jobs are valid: {error}"));
    AppState { config: Arc::new(config()), db, jobs }
}
