mod consents;
mod emails;
mod erasure;
mod exports;

use std::{sync::Arc, time::Duration};

use kernel::{
    AppError, AppState, Env, Event, JobSpec, Module, Services, StartupError, Trigger, db,
    mail::{Message, queue_mail},
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction, migrate::Migrator};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub use consents::has_consent;
pub use exports::EXPORT_READY;

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

pub(crate) const BUILD_EXPORT_JOB: &str = "privacy.build_export";
pub(crate) const ERASE_JOB: &str = "privacy.erase";

#[derive(Debug)]
pub(crate) struct Service {
    purposes: Vec<String>,
    gpc_purposes: Vec<String>,
    grace: Duration,
    export_ttl_days: i32,
    origin: String,
}

fn list(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|item| !item.is_empty()).map(str::to_owned).collect()
}

impl Service {
    fn from_env(env: &Env) -> Result<Self, StartupError> {
        let purposes =
            list(&env.or::<String>(
                "PRIVACY_PURPOSES",
                "marketing_email,product_analytics,personalized_ads".into(),
            )?);
        let gpc_purposes = list(&env.or::<String>("PRIVACY_GPC_PURPOSES", "personalized_ads".into())?);
        if gpc_purposes.iter().any(|purpose| !purposes.contains(purpose)) {
            return Err(kernel::ConfigError::Invalid("PRIVACY_GPC_PURPOSES").into());
        }
        Ok(Self {
            purposes,
            gpc_purposes,
            grace: Duration::from_hours(24 * env.or::<u64>("PRIVACY_ERASURE_GRACE_DAYS", 14)?),
            export_ttl_days: env.or("PRIVACY_EXPORT_TTL_DAYS", 7)?,
            origin: env.required("APP_PUBLIC_ORIGIN")?,
        })
    }

    pub(crate) fn settings_link(&self) -> String {
        format!("{}/settings/privacy", self.origin)
    }
}

pub(crate) fn service(state: &AppState) -> Result<&Arc<Service>, AppError> {
    state.service::<Arc<Service>>()
}

pub(crate) async fn scoped(
    state: &AppState,
    subject: Subject,
) -> Result<Transaction<'static, Postgres>, AppError> {
    Ok(match subject {
        Subject::User(id) => db::user_tx(&state.db, id).await?,
        Subject::Org(id) => db::tenant_tx(&state.db, id).await?,
    })
}

pub(crate) fn subject_id(subject: Subject) -> Uuid {
    match subject {
        Subject::User(id) | Subject::Org(id) => id,
    }
}

pub(crate) async fn notify(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    email: &emails::Email,
) -> Result<(), AppError> {
    let Some(user) = identity::find_user(state, conn, user_id).await? else {
        return Ok(());
    };
    let message = Message::notice(state, &user.locale, &user.email, &email.notice(&user.locale))?;
    queue_mail(state, conn, &message).await
}

#[derive(Debug)]
pub struct Privacy;

impl Module for Privacy {
    fn name(&self) -> &'static str {
        "privacy"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        services.insert(Arc::new(Service::from_env(env)?));
        Ok(())
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new()
            .routes(routes!(consents::list, consents::update))
            .routes(routes!(exports::list_user, exports::request_user))
            .routes(routes!(exports::download_user))
            .routes(routes!(erasure::status, erasure::schedule, erasure::cancel))
            .routes(routes!(exports::list_org, exports::request_org))
            .routes(routes!(exports::download_org))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new(BUILD_EXPORT_JOB, Trigger::Manual, exports::build),
            JobSpec::new(ERASE_JOB, Trigger::Manual, erasure::execute),
            JobSpec::new("privacy.expire_exports", Trigger::Every(Duration::from_hours(1)), expire_exports),
            JobSpec::new("privacy.resume_erasures", Trigger::Every(Duration::from_hours(1)), resume_erasures),
            JobSpec::new("privacy.org_deleted", Trigger::Event(tenancy::OrgDeleted::NAME), org_deleted),
        ]
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(PrivacyData))
    }
}

async fn resume_erasures(state: AppState, (): ()) -> Result<(), AppError> {
    let stalled = sqlx::query!(
        r#"SELECT id AS "id!", user_id AS "user_id!" FROM privacy.stalled_erasures($1)"#,
        ERASE_JOB
    )
    .fetch_all(&state.db)
    .await?;
    let mut conn = state.db.acquire().await?;
    for request in stalled {
        tracing::warn!(request = %request.id, "resuming stalled erasure");
        let job = erasure::Erase { request_id: request.id, user_id: request.user_id };
        state.jobs.enqueue(&mut conn, ERASE_JOB, &job).await?;
    }
    Ok(())
}

async fn org_deleted(state: AppState, event: tenancy::OrgDeleted) -> Result<(), AppError> {
    let mut tx = db::tenant_tx(&state.db, event.org_id).await?;
    sqlx::query!("DELETE FROM privacy.requests WHERE org_id = $1", event.org_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn expire_exports(state: AppState, (): ()) -> Result<(), AppError> {
    sqlx::query!("SELECT privacy.expire_exports()").fetch_one(&state.db).await?;
    Ok(())
}

#[derive(Debug)]
struct PrivacyData;

impl PersonalData for PrivacyData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "privacy",
            categories: &["consent decisions and their history", "data export and deletion requests"],
            purpose: "Record consent and fulfil data subject requests",
            legal_basis: "Legal obligation (GDPR Art. 6(1)(c), Art. 7(1) proof of consent)",
            retention: "Consents until account erasure; export files for 7 days; erasure records kept as proof",
            processors: &[],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            let Subject::User(user_id) = subject else {
                return Ok(Value::Null);
            };
            let mut tx = db::user_tx(&state.db, user_id).await?;
            let rows = sqlx::query!(
                "SELECT purpose, granted, policy_version, source, created_at FROM privacy.consents
                 WHERE user_id = $1 ORDER BY created_at",
                user_id
            )
            .fetch_all(&mut *tx)
            .await?;
            let requests = sqlx::query!(
                "SELECT kind, status, created_at, due_at, completed_at FROM privacy.requests
                 WHERE user_id = $1 ORDER BY created_at",
                user_id
            )
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(json!({
                "consent_history": rows.iter().map(|row| json!({
                    "purpose": row.purpose, "granted": row.granted, "policy_version": row.policy_version,
                    "source": row.source, "at": row.created_at.unix_timestamp(),
                })).collect::<Vec<_>>(),
                "requests": requests.iter().map(|row| json!({
                    "kind": row.kind, "status": row.status, "requested_at": row.created_at.unix_timestamp(),
                    "due_at": row.due_at.map(time::OffsetDateTime::unix_timestamp),
                    "completed_at": row.completed_at.map(time::OffsetDateTime::unix_timestamp),
                })).collect::<Vec<_>>(),
            }))
        })
    }

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            let Subject::User(user_id) = subject else {
                return Ok(());
            };
            let mut tx = db::user_tx(&state.db, user_id).await?;
            sqlx::query!("DELETE FROM privacy.consents WHERE user_id = $1", user_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query!("DELETE FROM privacy.requests WHERE user_id = $1 AND kind = 'export'", user_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        })
    }
}
