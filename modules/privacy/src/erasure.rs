use axum::{extract::State, http::StatusCode};
use identity::{Authenticated, RecentAuth};
use kernel::{
    AppError, AppState,
    audit::{self, Entry},
    db,
    http::Json,
    mail::{Message, queue_mail},
    privacy::{PersonalDataRegistry, Subject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{ERASE_JOB, emails::Email, notify, service};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Erase {
    pub request_id: Uuid,
    pub user_id: Uuid,
}

async fn check(state: &AppState, subject: Subject) -> Result<(), AppError> {
    let registry = state.service::<PersonalDataRegistry>()?.clone();
    for handler in registry.0.iter() {
        handler.check_erasure(state, subject).await?;
    }
    Ok(())
}

#[utoipa::path(post, path = "/privacy/erasure", tag = "privacy", responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn schedule(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let user_id = session.user_id;
    check(&state, Subject::User(user_id)).await?;
    let service = service(&state)?;
    let mut tx = db::user_tx(&state.db, user_id).await?;
    let request = sqlx::query!(
        "INSERT INTO privacy.requests (user_id, requested_by, kind, status, due_at)
         SELECT $1, $1, 'erasure', 'scheduled', now() + make_interval(secs => $2)
         WHERE NOT EXISTS (
           SELECT 1 FROM privacy.requests WHERE user_id = $1 AND kind = 'erasure' AND status IN ('scheduled', 'pending')
         )
         RETURNING id, due_at AS \"due_at!\"",
        user_id,
        service.grace.as_secs_f64()
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Conflict("account deletion is already scheduled".into()))?;
    state
        .jobs
        .enqueue_at(&mut tx, ERASE_JOB, &Erase { request_id: request.id, user_id }, service.grace)
        .await?;
    audit::record(
        &mut tx,
        Entry { action: "privacy.erasure_scheduled", actor: Some(user_id), ..Entry::default() },
    )
    .await?;
    let date = request.due_at.date().to_string();
    notify(&state, &mut tx, user_id, &Email::ErasureScheduled { date, link: service.settings_link() })
        .await?;
    tx.commit().await?;
    let due_at = request.due_at.format(&Rfc3339).map_err(AppError::internal)?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": request.id, "due_at": due_at }))))
}

#[utoipa::path(get, path = "/privacy/erasure", tag = "privacy", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn status(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Value>, AppError> {
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    let request = sqlx::query!(
        "SELECT id, due_at, status FROM privacy.requests
         WHERE user_id = $1 AND kind = 'erasure' AND status IN ('scheduled', 'pending')",
        session.user_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    tx.commit().await?;
    let due_at = request.due_at.map(|at| at.format(&Rfc3339)).transpose().map_err(AppError::internal)?;
    let status = if request.status == "pending" { "in_progress" } else { "scheduled" };
    Ok(Json(json!({ "id": request.id, "due_at": due_at, "status": status })))
}

#[utoipa::path(delete, path = "/privacy/erasure", tag = "privacy", responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn cancel(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<StatusCode, AppError> {
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    let cancelled = sqlx::query!(
        "UPDATE privacy.requests SET status = 'cancelled', completed_at = now()
         WHERE user_id = $1 AND kind = 'erasure' AND status = 'scheduled'",
        session.user_id
    )
    .execute(&mut *tx)
    .await?;
    if cancelled.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    audit::record(
        &mut tx,
        Entry { action: "privacy.erasure_cancelled", actor: Some(session.user_id), ..Entry::default() },
    )
    .await?;
    notify(&state, &mut tx, session.user_id, &Email::ErasureCancelled).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn finish(
    state: &AppState,
    input: &Erase,
    status: &str,
    detail: Option<String>,
) -> Result<(), AppError> {
    let mut tx = db::user_tx(&state.db, input.user_id).await?;
    sqlx::query!(
        "UPDATE privacy.requests SET status = $2, detail = $3, completed_at = now() WHERE id = $1 AND status = 'pending'",
        input.request_id,
        status,
        detail
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn execute(state: AppState, input: Erase) -> Result<(), AppError> {
    let mut tx = db::user_tx(&state.db, input.user_id).await?;
    let due = sqlx::query_scalar!(
        r#"SELECT due_at <= now() AS "due!" FROM privacy.requests
           WHERE id = $1 AND kind = 'erasure' AND status IN ('scheduled', 'pending') FOR UPDATE"#,
        input.request_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    match due {
        None => return Ok(()),
        Some(false) => return Err(AppError::internal("erasure is not due yet")),
        Some(true) => {}
    }
    sqlx::query!("UPDATE privacy.requests SET status = 'pending' WHERE id = $1", input.request_id)
        .execute(&mut *tx)
        .await?;
    let recipient = identity::find_user(&state, &mut tx, input.user_id).await?;
    tx.commit().await?;
    let subject = Subject::User(input.user_id);
    if let Err(error) = check(&state, subject).await {
        finish(&state, &input, "failed", Some(error.to_string())).await?;
        let mut conn = state.db.acquire().await?;
        notify(&state, &mut conn, input.user_id, &Email::ErasureFailed { reason: error.to_string() }).await?;
        return Ok(());
    }
    let registry = state.service::<PersonalDataRegistry>()?.clone();
    for handler in registry.0.iter().rev() {
        handler.erase(&state, subject).await?;
    }
    state.vault()?.shred(input.user_id).await?;
    let mut conn = state.db.acquire().await?;
    audit::record(
        &mut conn,
        Entry { action: "privacy.erasure_completed", actor: Some(input.user_id), ..Entry::default() },
    )
    .await?;
    if let Some(user) = recipient {
        let message = Message::notice(
            &state,
            &user.locale,
            &user.email,
            &Email::ErasureCompleted.notice(&user.locale),
        )?;
        queue_mail(&state, &mut conn, &message).await?;
    }
    drop(conn);
    finish(&state, &input, "completed", None).await?;
    let at = OffsetDateTime::now_utc();
    tracing::info!(request = %input.request_id, %at, "account erased");
    Ok(())
}
