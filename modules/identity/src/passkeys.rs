use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use kernel::{
    AppError, AppState,
    http::{ClientIp, Json},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential,
};

use crate::{
    account::{alert, session_response, signed_in},
    emails::Email,
    profile,
    service::service,
    session::{self, Authenticated, RecentAuth},
};

const CEREMONY_TTL_SECS: f64 = 300.0;

fn rejected(_: impl std::fmt::Debug) -> AppError {
    AppError::Unauthenticated
}

async fn start_ceremony(
    state: &AppState,
    user_id: Option<Uuid>,
    kind: &str,
    value: &impl Serialize,
) -> Result<Uuid, AppError> {
    Ok(sqlx::query_scalar!(
        "INSERT INTO identity.ceremonies (user_id, kind, state, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING id",
        user_id,
        kind,
        serde_json::to_value(value)?,
        CEREMONY_TTL_SECS
    )
    .fetch_one(&state.db)
    .await?)
}

async fn take_ceremony<T: DeserializeOwned>(
    state: &AppState,
    id: Uuid,
    user_id: Option<Uuid>,
    kind: &str,
) -> Result<T, AppError> {
    let value = sqlx::query_scalar!(
        "DELETE FROM identity.ceremonies
         WHERE id = $1 AND user_id IS NOT DISTINCT FROM $2 AND kind = $3 AND expires_at > now()
         RETURNING state",
        id,
        user_id,
        kind
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Invalid("invalid or expired ceremony".into()))?;
    Ok(serde_json::from_value(value)?)
}

#[utoipa::path(post, path = "/auth/passkeys/register/start", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn register_start(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
) -> Result<Json<Value>, AppError> {
    let service = service(&state)?;
    let mut conn = state.db.acquire().await?;
    let user = profile::require(&state, &mut conn, session.user_id).await?;
    drop(conn);
    let existing: Vec<CredentialID> = sqlx::query_scalar!(
        "SELECT credential_id FROM identity.passkeys WHERE user_id = $1",
        session.user_id
    )
    .fetch_all(&state.db)
    .await?;
    let display = if user.name.is_empty() { &user.email } else { &user.name };
    let (options, registration) = service
        .webauthn
        .start_passkey_registration(session.user_id, &user.email, display, Some(existing))
        .map_err(AppError::internal)?;
    let ceremony_id = start_ceremony(&state, Some(session.user_id), "register", &registration).await?;
    Ok(Json(json!({ "ceremony_id": ceremony_id, "options": options })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterFinish {
    ceremony_id: Uuid,
    name: String,
    #[schema(value_type = Object)]
    credential: RegisterPublicKeyCredential,
}

#[utoipa::path(post, path = "/auth/passkeys/register/finish", tag = "identity", request_body = RegisterFinish, responses((status = "2XX", body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn register_finish(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Json(input): Json<RegisterFinish>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    let service = service(&state)?;
    let registration: PasskeyRegistration =
        take_ceremony(&state, input.ceremony_id, Some(session.user_id), "register").await?;
    let passkey =
        service.webauthn.finish_passkey_registration(&input.credential, &registration).map_err(rejected)?;
    let name: String = input.name.trim().chars().take(64).collect();
    let mut tx = state.db.begin().await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO identity.passkeys (user_id, credential_id, passkey, name) VALUES ($1, $2, $3, $4)
         ON CONFLICT (credential_id) DO NOTHING RETURNING id",
        session.user_id,
        passkey.cred_id().as_slice(),
        serde_json::to_value(&passkey)?,
        if name.is_empty() { "Passkey".to_owned() } else { name }
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Conflict("passkey already registered".into()))?;
    alert(&state, &mut tx, session.user_id, "identity.passkey_added", &Email::PasskeyAdded).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct PasskeyInfo {
    id: Uuid,
    name: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    last_used_at: Option<OffsetDateTime>,
}

#[utoipa::path(get, path = "/auth/passkeys", tag = "identity", responses((status = 200, body = Vec<PasskeyInfo>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<PasskeyInfo>>, AppError> {
    Ok(Json(
        sqlx::query_as!(
            PasskeyInfo,
            "SELECT id, name, created_at, last_used_at FROM identity.passkeys WHERE user_id = $1 ORDER BY created_at",
            session.user_id
        )
        .fetch_all(&state.db)
        .await?,
    ))
}

#[utoipa::path(delete, path = "/auth/passkeys/{id}", tag = "identity", params(("id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn remove(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db.begin().await?;
    let removed =
        sqlx::query!("DELETE FROM identity.passkeys WHERE id = $1 AND user_id = $2", id, session.user_id)
            .execute(&mut *tx)
            .await?;
    if removed.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    alert(&state, &mut tx, session.user_id, "identity.passkey_removed", &Email::PasskeyRemoved).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/auth/passkeys/login/start", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn login_start(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
) -> Result<Json<Value>, AppError> {
    let service = service(&state)?;
    service.login_limit.hit(&ip.to_string())?;
    let (options, authentication) =
        service.webauthn.start_discoverable_authentication().map_err(AppError::internal)?;
    let ceremony_id = start_ceremony(&state, None, "login", &authentication).await?;
    Ok(Json(json!({ "ceremony_id": ceremony_id, "options": options })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginFinish {
    ceremony_id: Uuid,
    #[schema(value_type = Object)]
    credential: PublicKeyCredential,
}

#[utoipa::path(post, path = "/auth/passkeys/login/finish", tag = "identity", request_body = LoginFinish, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn login_finish(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<LoginFinish>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let authentication: DiscoverableAuthentication =
        take_ceremony(&state, input.ceremony_id, None, "login").await?;
    let (user_id, credential_id) =
        service.webauthn.identify_discoverable_authentication(&input.credential).map_err(rejected)?;
    let row = sqlx::query!(
        r#"SELECT p.id, p.passkey, u.email_verified_at IS NOT NULL AS "verified!"
           FROM identity.passkeys p JOIN identity.users u ON u.id = p.user_id
           WHERE p.credential_id = $1 AND p.user_id = $2"#,
        credential_id,
        user_id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::Unauthenticated)?;
    let mut passkey: Passkey = serde_json::from_value(row.passkey)?;
    let result = service
        .webauthn
        .finish_discoverable_authentication_v2(&input.credential, authentication, &passkey)
        .map_err(rejected)?;
    if !result.user_verified() || !row.verified {
        return Err(AppError::Unauthenticated);
    }
    passkey.update_credential(&result);
    let mut tx = state.db.begin().await?;
    sqlx::query!(
        "UPDATE identity.passkeys SET passkey = $2, last_used_at = now() WHERE id = $1",
        row.id,
        serde_json::to_value(&passkey)?
    )
    .execute(&mut *tx)
    .await?;
    let aal = if result.backup_eligible() { 2 } else { 3 };
    let token = session::create(&mut tx, service, user_id, aal, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, user_id, ip.0, "passkey").await?;
    tx.commit().await?;
    Ok(session_response(&token, service, json!({ "mfa_required": false })))
}
