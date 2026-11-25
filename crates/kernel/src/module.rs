use std::time::Duration;

use sqlx::migrate::Migrator;
use utoipa_axum::router::OpenApiRouter;

use std::sync::Arc;

use crate::{
    AppState, Env, JobSpec, Permission, Services, StartupError, Trigger, mail, privacy::PersonalData,
};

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

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new()
    }

    fn jobs(&self) -> Vec<JobSpec> {
        Vec::new()
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        None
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
            JobSpec::new(
                "kernel.prune_rate_limits",
                Trigger::Every(Duration::from_secs(3600)),
                prune_rate_limits,
            ),
            JobSpec::new("kernel.prune_audit_log", Trigger::Every(Duration::from_hours(24)), prune_audit_log),
        ]
    }
}

async fn prune_audit_log(state: AppState, (): ()) -> Result<(), crate::AppError> {
    let days = f64::from(state.config.audit_retention_days);
    sqlx::query!("SELECT kernel.prune_audit_log(make_interval(days => $1::float8::int))", days)
        .fetch_one(&state.db)
        .await?;
    Ok(())
}

async fn prune_rate_limits(state: AppState, (): ()) -> Result<(), crate::AppError> {
    sqlx::query!("DELETE FROM kernel.rate_limits WHERE window_start < now() - interval '1 day'")
        .execute(&state.db)
        .await?;
    Ok(())
}

async fn prune_jobs(state: AppState, (): ()) -> Result<(), crate::AppError> {
    sqlx::query!(
        "DELETE FROM kernel.jobs WHERE state IN ('done', 'dead') AND finished_at < now() - interval '14 days'"
    )
    .execute(&state.db)
    .await?;
    Ok(())
}
