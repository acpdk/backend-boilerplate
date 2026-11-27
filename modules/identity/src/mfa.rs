use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use kernel::{AppError, AppState, http::Json};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use totp_rs::{Builder, Secret, Totp};
use uuid::Uuid;

use crate::{
    account::{alert, session_response},
    emails::Email,
    profile,
    service::service,
    session::{self, RecentAuth, Session},
};

const RECOVERY_CODES: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

fn totp(secret: Vec<u8>, account: &str, issuer: &str) -> Result<Totp, AppError> {
    Builder::new()
        .with_secret(secret)
        .with_account_name(account)
        .with_issuer(Some(issuer))
        .build()
        .map_err(AppError::internal)
}

fn now() -> u64 {
    u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap_or_default()
}

fn recovery_code() -> String {
    let mut rng = rand::rng();
    let chars: String = (0..10)
        .map(|_| char::from(RECOVERY_ALPHABET[rng.random_range(0..RECOVERY_ALPHABET.len())]))
        .collect();
    format!("{}-{}", &chars[..5], &chars[5..])
}

fn code_index(state: &AppState, code: &str) -> Result<Vec<u8>, AppError> {
    Ok(state.vault()?.blind_index(&format!("recovery:{}", normalize_code(code))))
}

fn normalize_code(code: &str) -> String {
    let compact: String = code.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase();
    if compact.len() == 10 { format!("{}-{}", &compact[..5], &compact[5..]) } else { compact }
}

#[utoipa::path(post, path = "/auth/totp", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn setup(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
) -> Result<Json<Value>, AppError> {
    let service = service(&state)?;
    let random: [u8; 20] = rand::rng().random();
    let bytes = random.to_vec();
    let secret = Secret::from(random);
    let mut conn = state.db.acquire().await?;
    let email = profile::require(&state, &mut conn, session.user_id).await?.email;
    let sealed = state.vault()?.encrypt(session.user_id, profile::TOTP_SECRET, &secret.to_base32()).await?;
    let stored = sqlx::query!(
        "INSERT INTO identity.totp (user_id, secret) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret WHERE identity.totp.confirmed_at IS NULL",
        session.user_id,
        sealed
    )
    .execute(&mut *conn)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(AppError::Conflict("two-factor authentication is already enabled".into()));
    }
    let url = totp(bytes, &email, &service.product)?.to_url().map_err(AppError::internal)?;
    Ok(Json(json!({ "otpauth_url": url, "secret": secret.to_base32() })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeInput {
    code: String,
}

async fn check_totp(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    code: &str,
    confirmed: bool,
) -> Result<(), AppError> {
    let service = service(state)?;
    service.second_factor_attempt(state, user_id).await?;
    let row = sqlx::query!(
        "SELECT secret, last_step FROM identity.totp WHERE user_id = $1 AND (confirmed_at IS NOT NULL) = $2",
        user_id,
        confirmed
    )
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(AppError::Unauthenticated)?;
    let encoded = state
        .vault()?
        .decrypt(user_id, profile::TOTP_SECRET, &row.secret)
        .await?
        .ok_or(AppError::Unauthenticated)?;
    let secret = Secret::try_from_base32(&encoded).map_err(AppError::internal)?;
    let step = totp(secret.as_bytes().to_vec(), "account", &service.product)?
        .check(code.trim(), now())
        .ok_or(AppError::Unauthenticated)?;
    let step = i64::try_from(step).map_err(AppError::internal)?;
    let accepted = sqlx::query!(
        "UPDATE identity.totp SET last_step = $2, confirmed_at = coalesce(confirmed_at, now())
         WHERE user_id = $1 AND last_step < $2",
        user_id,
        step
    )
    .execute(conn)
    .await?;
    if accepted.rows_affected() == 0 {
        return Err(AppError::Unauthenticated);
    }
    service.mfa_attempts.reset(state, &user_id.to_string()).await?;
    Ok(())
}

#[utoipa::path(post, path = "/auth/totp/confirm", tag = "identity", request_body = CodeInput, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn confirm(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    headers: HeaderMap,
    Json(input): Json<CodeInput>,
) -> Result<Response, AppError> {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| recovery_code()).collect();
    let hashes = codes.iter().map(|code| code_index(&state, code)).collect::<Result<Vec<_>, _>>()?;
    let mut tx = state.db.begin().await?;
    check_totp(&state, &mut tx, session.user_id, &input.code, false).await?;
    sqlx::query!("DELETE FROM identity.recovery_codes WHERE user_id = $1", session.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "INSERT INTO identity.recovery_codes (user_id, code_hash) SELECT $1, unnest($2::bytea[])",
        session.user_id,
        &hashes
    )
    .execute(&mut *tx)
    .await?;
    let service = service(&state)?;
    let token = session::elevate(&mut tx, service, &session).await?;
    alert(&state, &mut tx, session.user_id, "identity.totp_enabled", &Email::TotpEnabled).await?;
    tx.commit().await?;
    Ok(session_response(&token, service, &headers, json!({ "recovery_codes": codes })))
}

#[utoipa::path(delete, path = "/auth/totp", tag = "identity", responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn disable(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db.begin().await?;
    sqlx::query!("DELETE FROM identity.totp WHERE user_id = $1", session.user_id).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM identity.recovery_codes WHERE user_id = $1", session.user_id)
        .execute(&mut *tx)
        .await?;
    let service = service(&state)?;
    session::revoke_all(&mut tx, service, session.user_id, Some(session.session_id)).await?;
    alert(&state, &mut tx, session.user_id, "identity.totp_disabled", &Email::TotpDisabled).await?;
    tx.commit().await?;
    service.forget_session(&session.token_hash);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/auth/mfa/totp", tag = "identity", request_body = CodeInput, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn verify_totp(
    State(state): State<AppState>,
    Session(session): Session,
    headers: HeaderMap,
    Json(input): Json<CodeInput>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let mut conn = state.db.acquire().await?;
    check_totp(&state, &mut conn, session.user_id, &input.code, true).await?;
    let token = session::elevate(&mut conn, service, &session).await?;
    Ok(session_response(&token, service, &headers, json!({ "mfa_required": false })))
}

#[utoipa::path(post, path = "/auth/mfa/recovery", tag = "identity", request_body = CodeInput, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn verify_recovery(
    State(state): State<AppState>,
    Session(session): Session,
    headers: HeaderMap,
    Json(input): Json<CodeInput>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    service.second_factor_attempt(&state, session.user_id).await?;
    let mut tx = state.db.begin().await?;
    let remaining = sqlx::query_scalar!(
        r#"WITH used AS (
             DELETE FROM identity.recovery_codes WHERE user_id = $1 AND code_hash = $2 RETURNING user_id
           )
           SELECT count(*) - 1 AS "remaining!" FROM identity.recovery_codes
           WHERE user_id = $1 AND EXISTS (SELECT 1 FROM used)"#,
        session.user_id,
        code_index(&state, &input.code)?
    )
    .fetch_one(&mut *tx)
    .await?;
    if remaining < 0 {
        return Err(AppError::Unauthenticated);
    }
    let token = session::elevate(&mut tx, service, &session).await?;
    alert(
        &state,
        &mut tx,
        session.user_id,
        "identity.recovery_code_used",
        &Email::RecoveryCodeUsed { remaining },
    )
    .await?;
    tx.commit().await?;
    Ok(session_response(
        &token,
        service,
        &headers,
        json!({ "mfa_required": false, "recovery_codes_remaining": remaining }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_round_trip_through_normalization() {
        let code = recovery_code();
        assert_eq!(code.len(), 11);
        assert_eq!(normalize_code(&code.to_lowercase().replace('-', " ")), code);
    }
}
