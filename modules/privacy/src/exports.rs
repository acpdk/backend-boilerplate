use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use identity::{Authenticated, RecentAuth};
use kernel::{
    AppError, AppState, Notification,
    audit::{self, Entry},
    http::Json,
    privacy::{PersonalDataRegistry, Subject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenancy::Member;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{BUILD_EXPORT_JOB, emails::Email, notify, scoped, service, subject_id};

const EXPORT_CONTEXT: &str = "privacy.export";
pub const EXPORT_READY: &str = "privacy.export_ready";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct BuildExport {
    request_id: Uuid,
    subject: Subject,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct ExportView {
    id: Uuid,
    status: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

async fn create(
    state: &AppState,
    subject: Subject,
    requester: Uuid,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let (user_id, org_id) = match subject {
        Subject::User(id) => (Some(id), None),
        Subject::Org(id) => (None, Some(id)),
    };
    let mut tx = scoped(state, subject).await?;
    sqlx::query!(
        "UPDATE privacy.requests SET status = 'failed', detail = 'timed out', completed_at = now()
         WHERE kind = 'export' AND status = 'pending' AND created_at < now() - interval '1 day'
           AND user_id IS NOT DISTINCT FROM $1 AND org_id IS NOT DISTINCT FROM $2",
        user_id,
        org_id
    )
    .execute(&mut *tx)
    .await?;
    let pending = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM privacy.requests WHERE kind = 'export' AND status = 'pending'
             AND user_id IS NOT DISTINCT FROM $1 AND org_id IS NOT DISTINCT FROM $2) AS "pending!""#,
        user_id,
        org_id
    )
    .fetch_one(&mut *tx)
    .await?;
    if pending {
        return Err(AppError::Conflict("an export is already being prepared".into()));
    }
    let id = sqlx::query_scalar!(
        "INSERT INTO privacy.requests (user_id, org_id, requested_by, kind, status) VALUES ($1, $2, $3, 'export', 'pending')
         RETURNING id",
        user_id,
        org_id,
        requester
    )
    .fetch_one(&mut *tx)
    .await?;
    state.jobs.enqueue(&mut tx, BUILD_EXPORT_JOB, &BuildExport { request_id: id, subject }).await?;
    let entry = Entry {
        action: "privacy.export_requested",
        actor: Some(requester),
        org: org_id,
        target: Some(id.to_string()),
        ..Entry::default()
    };
    audit::record(&mut tx, entry).await?;
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": id }))))
}

async fn list(state: &AppState, subject: Subject) -> Result<Json<Vec<ExportView>>, AppError> {
    let mut tx = scoped(state, subject).await?;
    let exports = sqlx::query_as!(
        ExportView,
        "SELECT id, status, created_at, expires_at FROM privacy.requests
         WHERE kind = 'export' AND (user_id = $1 OR org_id = $1) ORDER BY created_at DESC LIMIT 20",
        subject_id(subject)
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(exports))
}

async fn download(state: &AppState, subject: Subject, id: Uuid) -> Result<Response, AppError> {
    let mut tx = scoped(state, subject).await?;
    let sealed = sqlx::query_scalar!(
        r#"SELECT result AS "result!" FROM privacy.requests
           WHERE id = $1 AND (user_id = $2 OR org_id = $2) AND status = 'ready' AND expires_at > now() AND result IS NOT NULL"#,
        id,
        subject_id(subject)
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    tx.commit().await?;
    let document = state
        .vault()?
        .decrypt(subject_id(subject), EXPORT_CONTEXT, &sealed)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"export.json\""),
        ],
        document,
    )
        .into_response())
}

#[utoipa::path(post, path = "/privacy/exports", tag = "privacy", responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn request_user(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
) -> Result<(StatusCode, Json<Value>), AppError> {
    create(&state, Subject::User(session.user_id), session.user_id).await
}

#[utoipa::path(post, path = "/orgs/{org_id}/exports", tag = "privacy", params(("org_id" = uuid::Uuid, Path)), responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn request_org(
    State(state): State<AppState>,
    member: Member,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let requester = member.require_owner()?.user_id;
    create(&state, Subject::Org(member.org_id), requester).await
}

#[utoipa::path(get, path = "/privacy/exports", tag = "privacy", responses((status = 200, body = Vec<ExportView>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list_user(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<ExportView>>, AppError> {
    list(&state, Subject::User(session.user_id)).await
}

#[utoipa::path(get, path = "/orgs/{org_id}/exports", tag = "privacy", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Vec<ExportView>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list_org(
    State(state): State<AppState>,
    member: Member,
) -> Result<Json<Vec<ExportView>>, AppError> {
    member.require_owner()?;
    list(&state, Subject::Org(member.org_id)).await
}

#[utoipa::path(get, path = "/privacy/exports/{id}", tag = "privacy", params(("id" = uuid::Uuid, Path)), responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn download_user(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Path(id): Path<Uuid>,
) -> Result<Response, AppError> {
    download(&state, Subject::User(session.user_id), id).await
}

#[utoipa::path(get, path = "/orgs/{org_id}/exports/{id}", tag = "privacy", params(("org_id" = uuid::Uuid, Path), ("id" = uuid::Uuid, Path)), responses((status = 200, description = "Export document"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn download_org(
    State(state): State<AppState>,
    member: Member,
    Path((_, id)): Path<(Uuid, Uuid)>,
) -> Result<Response, AppError> {
    member.require_owner()?;
    download(&state, Subject::Org(member.org_id), id).await
}

pub(crate) async fn build(state: AppState, input: BuildExport) -> Result<(), AppError> {
    let registry = state.service::<PersonalDataRegistry>()?.clone();
    let mut sections = BTreeMap::new();
    for handler in registry.0.iter() {
        let value = handler.export(&state, input.subject).await?;
        if !value.is_null() {
            sections.insert(handler.declaration().module, value);
        }
    }
    let document = json!({
        "generated_at": OffsetDateTime::now_utc().unix_timestamp(),
        "subject": input.subject,
        "format": "application/json; schema=backend-export-v1",
        "data": sections,
    });
    let service = service(&state)?;
    let mut tx = scoped(&state, input.subject).await?;
    let pending = sqlx::query_scalar!(
        "SELECT id FROM privacy.requests WHERE id = $1 AND status = 'pending' FOR UPDATE",
        input.request_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    let alive = match input.subject {
        Subject::Org(id) => {
            sqlx::query_scalar!("SELECT id FROM tenancy.organizations WHERE id = $1 FOR KEY SHARE", id)
                .fetch_optional(&mut *tx)
                .await?
        }
        Subject::User(id) => {
            sqlx::query_scalar!("SELECT id FROM identity.users WHERE id = $1 FOR KEY SHARE", id)
                .fetch_optional(&mut *tx)
                .await?
        }
    };
    if pending.is_none() || alive.is_none() {
        return Ok(());
    }
    let sealed =
        state.vault()?.encrypt(subject_id(input.subject), EXPORT_CONTEXT, &document.to_string()).await?;
    let requester = sqlx::query_scalar!(
        "UPDATE privacy.requests SET result = $2, status = 'ready', completed_at = now(),
           expires_at = now() + make_interval(days => $3)
         WHERE id = $1 AND status = 'pending' RETURNING requested_by",
        input.request_id,
        sealed,
        service.export_ttl_days
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(requester) = requester {
        notify(&state, &mut tx, requester, &Email::ExportReady { link: service.settings_link() }).await?;
        let ready = Notification {
            user_id: requester,
            kind: EXPORT_READY.to_owned(),
            id: Some(input.request_id.to_string()),
        };
        state.jobs.publish(&mut tx, &ready).await?;
    }
    tx.commit().await?;
    Ok(())
}
