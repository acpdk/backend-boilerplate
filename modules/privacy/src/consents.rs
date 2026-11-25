use axum::extract::State;
use identity::Authenticated;
use kernel::{
    AppError, AppState,
    audit::{self, Entry},
    db,
    http::{Gpc, Json},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Service, service};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ConsentState {
    purpose: String,
    granted: bool,
    policy_version: Option<String>,
    source: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    updated_at: Option<OffsetDateTime>,
}

async fn current(
    conn: &mut PgConnection,
    user_id: Uuid,
    service: &Service,
) -> Result<Vec<ConsentState>, AppError> {
    let rows = sqlx::query!(
        "SELECT DISTINCT ON (purpose) purpose, granted, policy_version, source, created_at
         FROM privacy.consents WHERE user_id = $1 ORDER BY purpose, created_at DESC",
        user_id
    )
    .fetch_all(conn)
    .await?;
    Ok(service
        .purposes
        .iter()
        .map(|purpose| {
            let row = rows.iter().find(|row| &row.purpose == purpose);
            ConsentState {
                purpose: purpose.clone(),
                granted: row.is_some_and(|row| row.granted),
                policy_version: row.map(|row| row.policy_version.clone()),
                source: row.map(|row| row.source.clone()),
                updated_at: row.map(|row| row.created_at),
            }
        })
        .collect())
}

async fn record(
    conn: &mut PgConnection,
    user_id: Uuid,
    purpose: &str,
    granted: bool,
    version: &str,
    source: &str,
) -> Result<(), AppError> {
    sqlx::query!(
        "INSERT INTO privacy.consents (user_id, purpose, granted, policy_version, source) VALUES ($1, $2, $3, $4, $5)",
        user_id,
        purpose,
        granted,
        version,
        source
    )
    .execute(&mut *conn)
    .await?;
    let entry = Entry {
        action: if granted { "privacy.consent_granted" } else { "privacy.consent_withdrawn" },
        actor: Some(user_id),
        target: Some(format!("{purpose} ({source})")),
        ..Entry::default()
    };
    audit::record(conn, entry).await
}

async fn honour_gpc(conn: &mut PgConnection, user_id: Uuid, service: &Service) -> Result<(), AppError> {
    for state in current(conn, user_id, service).await? {
        if state.granted && service.gpc_purposes.contains(&state.purpose) {
            let version = state.policy_version.unwrap_or_default();
            record(conn, user_id, &state.purpose, false, &version, "gpc").await?;
        }
    }
    Ok(())
}

#[utoipa::path(get, path = "/privacy/consents", tag = "privacy", responses((status = 200, body = Vec<ConsentState>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Gpc(gpc): Gpc,
) -> Result<Json<Vec<ConsentState>>, AppError> {
    let service = service(&state)?;
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    if gpc {
        honour_gpc(&mut tx, session.user_id, service).await?;
    }
    let states = current(&mut tx, session.user_id, service).await?;
    tx.commit().await?;
    Ok(Json(states))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    purpose: String,
    granted: bool,
    policy_version: String,
}

#[utoipa::path(put, path = "/privacy/consents", tag = "privacy", request_body = Update, responses((status = 200, body = Vec<ConsentState>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn update(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Gpc(gpc): Gpc,
    Json(input): Json<Update>,
) -> Result<Json<Vec<ConsentState>>, AppError> {
    let service = service(&state)?;
    if !service.purposes.contains(&input.purpose) {
        return Err(AppError::Invalid(format!("unknown purpose {}", input.purpose)));
    }
    let version = input.policy_version.trim();
    if version.is_empty() || version.len() > 64 {
        return Err(AppError::Invalid("policy_version is required".into()));
    }
    let blocked = gpc && input.granted && service.gpc_purposes.contains(&input.purpose);
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    let source = if blocked { "gpc" } else { "user" };
    record(&mut tx, session.user_id, &input.purpose, input.granted && !blocked, version, source).await?;
    if gpc {
        honour_gpc(&mut tx, session.user_id, service).await?;
    }
    let states = current(&mut tx, session.user_id, service).await?;
    tx.commit().await?;
    Ok(Json(states))
}

pub async fn has_consent(state: &AppState, user_id: Uuid, purpose: &str) -> Result<bool, AppError> {
    let mut tx = db::user_tx(&state.db, user_id).await?;
    let granted = sqlx::query_scalar!(
        "SELECT granted FROM privacy.consents WHERE user_id = $1 AND purpose = $2 ORDER BY created_at DESC LIMIT 1",
        user_id,
        purpose
    )
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(granted.unwrap_or(false))
}
