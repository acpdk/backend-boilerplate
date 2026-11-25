use std::time::Duration;

use axum::Router;
use sqlx::migrate::Migrator;

use crate::{AppState, Env, JobSpec, Permission, Services, StartupError, Trigger, mail};

static NO_MIGRATIONS: Migrator = Migrator::DEFAULT;
static KERNEL_MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

pub trait Module: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    fn init(&self, _env: &Env, _services: &mut Services) -> Result<(), StartupError> {
        Ok(())
    }

    fn permissions(&self) -> &'static [Permission] {
        &[]
    }

    fn migrations(&self) -> &'static Migrator {
        &NO_MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
    }

    fn jobs(&self) -> Vec<JobSpec> {
        Vec::new()
    }
}

#[derive(Debug)]
pub struct Kernel;

impl Module for Kernel {
    fn name(&self) -> &'static str {
        "kernel"
    }

    fn migrations(&self) -> &'static Migrator {
        &KERNEL_MIGRATIONS
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new("kernel.prune_jobs", Trigger::Every(Duration::from_secs(3600)), prune_jobs),
            JobSpec::new(mail::SEND_MAIL_JOB, Trigger::Manual, mail::send_mail),
        ]
    }
}

async fn prune_jobs(state: AppState, (): ()) -> Result<(), crate::AppError> {
    sqlx::query!(
        "DELETE FROM kernel.jobs WHERE state IN ('done', 'dead') AND finished_at < now() - interval '14 days'"
    )
    .execute(&state.db)
    .await?;
    Ok(())
}
