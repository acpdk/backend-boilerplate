use std::sync::Arc;

use axum::extract::State;
use identity::Authenticated;
use kernel::{
    AppError, AppState, Module, Permission, db,
    http::{Json, Query},
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenancy::Member;
use time::OffsetDateTime;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub const AUDIT_VIEW: Permission = Permission("audit.view");

static PERMISSIONS: [Permission; 1] = [AUDIT_VIEW];
const MAX_PAGE: i64 = 200;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub(crate) struct Page {
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[param(value_type = Option<String>, format = DateTime)]
    before: Option<OffsetDateTime>,
    limit: Option<i64>,
}

impl Page {
    fn limit(&self) -> i64 {
        self.limit.unwrap_or(50).clamp(1, MAX_PAGE)
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct Event {
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    action: String,
    actor_id: Option<Uuid>,
    target: Option<String>,
    ip_prefix: Option<String>,
}

#[utoipa::path(get, path = "/me/security-log", tag = "audit", params(Page), responses((status = 200, body = Vec<Event>), (status = "4XX", body = kernel::Problem)))]
async fn security_log(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Query(page): Query<Page>,
) -> Result<Json<Vec<Event>>, AppError> {
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    let events = sqlx::query_as!(
        Event,
        "SELECT id, at, action, actor_id, target, ip_prefix FROM kernel.audit_log
         WHERE actor_id = $1 AND org_id IS NULL AND ($2::timestamptz IS NULL OR at < $2)
         ORDER BY at DESC LIMIT $3",
        session.user_id,
        page.before,
        page.limit()
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(events))
}

#[utoipa::path(get, path = "/orgs/{org_id}/audit-log", tag = "audit", params(("org_id" = uuid::Uuid, Path), Page), responses((status = 200, body = Vec<Event>), (status = "4XX", body = kernel::Problem)))]
async fn org_log(
    State(state): State<AppState>,
    member: Member,
    Query(page): Query<Page>,
) -> Result<Json<Vec<Event>>, AppError> {
    member.require(AUDIT_VIEW)?;
    let mut tx = member.tx(&state.db).await?;
    let events = sqlx::query_as!(
        Event,
        "SELECT id, at, action, actor_id, target, ip_prefix FROM kernel.audit_log
         WHERE org_id = $1 AND ($2::timestamptz IS NULL OR at < $2) ORDER BY at DESC LIMIT $3",
        member.org_id,
        page.before,
        page.limit()
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(events))
}

#[derive(Debug)]
pub struct Audit;

impl Module for Audit {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn permissions(&self) -> &'static [Permission] {
        &PERMISSIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new().routes(routes!(security_log)).routes(routes!(org_log))
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(AuditData))
    }
}

#[derive(Debug)]
struct AuditData;

impl PersonalData for AuditData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "audit",
            categories: &["security and administrative actions", "actor id", "network prefix (/24 or /48)"],
            purpose: "Detect abuse, investigate incidents and meet breach notification duties",
            legal_basis: "Legitimate interest and legal obligation (GDPR Art. 6(1)(c)/(f), Art. 32-34)",
            retention: "APP_AUDIT_RETENTION_DAYS (default 365 days); kept pseudonymous after account erasure",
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
                "SELECT at, org_id, action, target, ip_prefix FROM kernel.audit_log WHERE actor_id = $1 ORDER BY at",
                user_id
            )
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(json!(rows.iter().map(|row| json!({
                "at": row.at.unix_timestamp(), "organization_id": row.org_id, "action": row.action, "target": row.target, "network": row.ip_prefix,
            })).collect::<Vec<_>>()))
        })
    }

    fn erase<'a>(&'a self, _state: &'a AppState, _subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
