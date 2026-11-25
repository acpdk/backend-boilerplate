use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernel::{
    AppError, AppState, Event,
    http::{ClientIp, Json},
    mail::{LOCALES, Message, negotiate_locale, queue_mail},
    token,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    emails::Email,
    password::{check_policy, reject_breached},
    service::{Service, service},
    session::{self, Authenticated, RecentAuth, set_cookie},
};

const VERIFY_EMAIL: &str = "verify_email";
const RESET_PASSWORD: &str = "reset_password";
const VERIFY_TTL_SECS: f64 = 86_400.0;
const RESET_TTL_SECS: f64 = 1_800.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRegistered {
    pub user_id: Uuid,
}

impl Event for UserRegistered {
    const NAME: &'static str = "identity.user_registered";
}

pub fn normalize_email(raw: &str) -> Result<String, AppError> {
    let email = raw.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.chars().any(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
        });
    if valid { Ok(email) } else { Err(AppError::Invalid("invalid email address".into())) }
}

fn clean_name(raw: &str) -> Result<String, AppError> {
    let name = raw.trim();
    if name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(AppError::Invalid("invalid name".into()));
    }
    Ok(name.to_owned())
}

async fn issue_token(
    conn: &mut PgConnection,
    user_id: Uuid,
    purpose: &str,
    ttl_secs: f64,
) -> Result<String, AppError> {
    sqlx::query!("DELETE FROM identity.tokens WHERE user_id = $1 AND purpose = $2", user_id, purpose)
        .execute(&mut *conn)
        .await?;
    let token = token::random_token();
    sqlx::query!(
        "INSERT INTO identity.tokens (token_hash, user_id, purpose, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
        token::hash_token(&token),
        user_id,
        purpose,
        ttl_secs
    )
    .execute(conn)
    .await?;
    Ok(token)
}

async fn consume_token(conn: &mut PgConnection, token: &str, purpose: &str) -> Result<Uuid, AppError> {
    sqlx::query_scalar!(
        "DELETE FROM identity.tokens WHERE token_hash = $1 AND purpose = $2 AND expires_at > now() RETURNING user_id",
        token::hash_token(token),
        purpose
    )
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| AppError::Invalid("invalid or expired token".into()))
}

pub(crate) async fn send(
    state: &AppState,
    conn: &mut PgConnection,
    to: &str,
    locale: &str,
    email: &Email,
) -> Result<(), AppError> {
    queue_mail(state, conn, &Message::notice(state, locale, to, &email.notice(locale))?).await
}

pub(crate) async fn notify_user(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    email: &Email,
) -> Result<(), AppError> {
    let user = sqlx::query!("SELECT email, locale FROM identity.users WHERE id = $1", user_id)
        .fetch_one(&mut *conn)
        .await?;
    send(state, conn, &user.email, &user.locale, email).await
}

fn locale(requested: Option<&str>, headers: &HeaderMap) -> &'static str {
    let accept = headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|value| value.to_str().ok());
    negotiate_locale(requested.or(accept))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signup {
    email: String,
    password: String,
    #[serde(default)]
    name: String,
    locale: Option<String>,
}

pub(crate) async fn signup(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<Signup>,
) -> Result<StatusCode, AppError> {
    let locale = locale(input.locale.as_deref(), &headers);
    let service = service(&state)?;
    service.signup_limit.hit(&ip.to_string())?;
    let email = normalize_email(&input.email)?;
    let name = clean_name(&input.name)?;
    check_policy(&input.password, &email, false, &service.product)?;
    reject_breached(service.breach_check.as_ref(), &input.password).await?;
    let hash = service.hasher.hash(input.password).await?;
    let mut tx = state.db.begin().await?;
    let created = sqlx::query_scalar!(
        "INSERT INTO identity.users (email, name, locale) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING id",
        email,
        name,
        locale
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user_id) = created {
        sqlx::query!("INSERT INTO identity.passwords (user_id, hash) VALUES ($1, $2)", user_id, hash)
            .execute(&mut *tx)
            .await?;
        let token = issue_token(&mut tx, user_id, VERIFY_EMAIL, VERIFY_TTL_SECS).await?;
        let link = service.link("verify-email", &token);
        send(&state, &mut tx, &email, locale, &Email::ConfirmAddress { link }).await?;
        state.jobs.publish(&mut tx, &UserRegistered { user_id }).await?;
    } else {
        let link = service.page("reset-password");
        send(&state, &mut tx, &email, locale, &Email::SignupAttempt { link }).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenInput {
    token: String,
}

pub(crate) async fn verify_email(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<TokenInput>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let mut tx = state.db.begin().await?;
    let user_id = consume_token(&mut tx, &input.token, VERIFY_EMAIL).await?;
    sqlx::query!(
        "UPDATE identity.users SET email_verified_at = coalesce(email_verified_at, now()) WHERE id = $1",
        user_id
    )
    .execute(&mut *tx)
    .await?;
    let token = session::create(&mut tx, service, user_id, 1, &session::client(&headers, ip)).await?;
    tx.commit().await?;
    Ok((set_cookie(&token, service), Json(json!({ "mfa_required": false }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credentials {
    email: String,
    password: String,
}

pub(crate) async fn login(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    service.login_limit.hit(&ip.0.to_string())?;
    let email = normalize_email(&input.email).unwrap_or_default();
    if service.account_failures.exceeded(&email) {
        return Err(AppError::RateLimited { retry_after_secs: 900 });
    }
    let account = sqlx::query!(
        r#"SELECT u.id, u.locale, u.email_verified_at IS NOT NULL AS "verified!", p.hash AS "hash?",
             EXISTS (SELECT 1 FROM identity.totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS "mfa!"
           FROM identity.users u LEFT JOIN identity.passwords p ON p.user_id = u.id
           WHERE u.email = $1"#,
        email
    )
    .fetch_optional(&state.db)
    .await?;
    let hash = account.as_ref().and_then(|account| account.hash.clone());
    let verification = service.hasher.verify(input.password.clone(), hash).await?;
    let account = match account {
        Some(account) if verification.valid => account,
        other => {
            let failures = &service.account_failures;
            if let Some(locked) = other.filter(|_| failures.record(&email) == failures.limit()) {
                let mut conn = state.db.acquire().await?;
                let link = service.page("reset-password");
                send(&state, &mut conn, &email, &locked.locale, &Email::AccountLocked { link }).await?;
            }
            return Err(AppError::Unauthenticated);
        }
    };
    service.account_failures.reset(&email);
    let mut tx = state.db.begin().await?;
    if !account.verified {
        let token = issue_token(&mut tx, account.id, VERIFY_EMAIL, VERIFY_TTL_SECS).await?;
        let link = service.link("verify-email", &token);
        send(&state, &mut tx, &email, &account.locale, &Email::ConfirmAddress { link }).await?;
        tx.commit().await?;
        return Err(AppError::Conflict("email address not verified".into()));
    }
    if verification.outdated {
        let hash = service.hasher.hash(input.password).await?;
        sqlx::query!("UPDATE identity.passwords SET hash = $2 WHERE user_id = $1", account.id, hash)
            .execute(&mut *tx)
            .await?;
    }
    let token = session::create(&mut tx, service, account.id, 1, &session::client(&headers, ip)).await?;
    tx.commit().await?;
    Ok((set_cookie(&token, service), Json(json!({ "mfa_required": account.mfa }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordInput {
    password: String,
}

pub(crate) async fn reauthenticate(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<PasswordInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    service.mfa_attempts.hit(&session.user_id.to_string())?;
    let hash = sqlx::query_scalar!("SELECT hash FROM identity.passwords WHERE user_id = $1", session.user_id)
        .fetch_optional(&state.db)
        .await?;
    if !service.hasher.verify(input.password, hash).await?.valid {
        return Err(AppError::Unauthenticated);
    }
    let mut conn = state.db.acquire().await?;
    session::refresh_authentication(&mut conn, service, &session).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailInput {
    email: String,
}

pub(crate) async fn forgot_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Json(input): Json<EmailInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    service.signup_limit.hit(&ip.to_string())?;
    let email = normalize_email(&input.email)?;
    let mut tx = state.db.begin().await?;
    if let Some(user) = sqlx::query!("SELECT id, locale FROM identity.users WHERE email = $1", email)
        .fetch_optional(&mut *tx)
        .await?
    {
        let token = issue_token(&mut tx, user.id, RESET_PASSWORD, RESET_TTL_SECS).await?;
        let link = service.link("reset-password", &token);
        send(&state, &mut tx, &email, &user.locale, &Email::ResetPassword { link }).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResetInput {
    token: String,
    password: String,
}

pub(crate) async fn reset_password(
    State(state): State<AppState>,
    Json(input): Json<ResetInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    let mut tx = state.db.begin().await?;
    let user_id = consume_token(&mut tx, &input.token, RESET_PASSWORD).await?;
    let account = sqlx::query!(
        r#"SELECT email, EXISTS (SELECT 1 FROM identity.totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)
             AS "mfa!" FROM identity.users u WHERE id = $1"#,
        user_id
    )
    .fetch_one(&mut *tx)
    .await?;
    check_policy(&input.password, &account.email, account.mfa, &service.product)?;
    reject_breached(service.breach_check.as_ref(), &input.password).await?;
    let hash = service.hasher.hash(input.password).await?;
    store_password(&mut tx, user_id, &hash).await?;
    sqlx::query!(
        "UPDATE identity.users SET email_verified_at = coalesce(email_verified_at, now()) WHERE id = $1",
        user_id
    )
    .execute(&mut *tx)
    .await?;
    session::revoke_all(&mut tx, service, user_id, None).await?;
    notify_user(&state, &mut tx, user_id, &Email::PasswordReset).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn store_password(conn: &mut PgConnection, user_id: Uuid, hash: &str) -> Result<(), AppError> {
    sqlx::query!(
        "INSERT INTO identity.passwords (user_id, hash) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET hash = excluded.hash, updated_at = now()",
        user_id,
        hash
    )
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangePassword {
    current_password: Option<String>,
    new_password: String,
}

pub(crate) async fn change_password(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Json(input): Json<ChangePassword>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    let account = sqlx::query!(
        r#"SELECT u.email, p.hash AS "hash?" FROM identity.users u
           LEFT JOIN identity.passwords p ON p.user_id = u.id WHERE u.id = $1"#,
        session.user_id
    )
    .fetch_one(&state.db)
    .await?;
    if let Some(hash) = account.hash {
        let current = input.current_password.unwrap_or_default();
        if !service.hasher.verify(current, Some(hash)).await?.valid {
            return Err(AppError::Unauthenticated);
        }
    }
    check_policy(&input.new_password, &account.email, session.mfa_enabled, &service.product)?;
    reject_breached(service.breach_check.as_ref(), &input.new_password).await?;
    let hash = service.hasher.hash(input.new_password).await?;
    let mut tx = state.db.begin().await?;
    store_password(&mut tx, session.user_id, &hash).await?;
    session::revoke_all(&mut tx, service, session.user_id, Some(session.session_id)).await?;
    notify_user(&state, &mut tx, session.user_id, &Email::PasswordChanged).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub(crate) struct Me {
    id: Uuid,
    email: String,
    name: String,
    locale: String,
    email_verified: bool,
    mfa_enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
}

pub(crate) async fn me(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Me>, AppError> {
    let row = sqlx::query!(
        "SELECT id, email, name, locale, created_at FROM identity.users WHERE id = $1",
        session.user_id
    )
    .fetch_one(&state.db)
    .await?;
    Ok(Json(Me {
        id: row.id,
        email: row.email,
        name: row.name,
        locale: row.locale,
        email_verified: session.email_verified,
        mfa_enabled: session.mfa_enabled,
        created_at: row.created_at,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateMe {
    name: Option<String>,
    locale: Option<String>,
}

pub(crate) async fn update_me(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<UpdateMe>,
) -> Result<StatusCode, AppError> {
    let name = input.name.as_deref().map(clean_name).transpose()?;
    if input.locale.as_deref().is_some_and(|locale| !LOCALES.contains(&locale)) {
        return Err(AppError::Invalid(format!("locale must be one of {}", LOCALES.join(", "))));
    }
    sqlx::query!(
        "UPDATE identity.users SET name = coalesce($2, name), locale = coalesce($3, locale) WHERE id = $1",
        session.user_id,
        name,
        input.locale
    )
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn session_response(token: &str, service: &Service, body: Value) -> Response {
    (set_cookie(token, service), Json(body)).into_response()
}

#[derive(Debug, Clone)]
pub struct UserProfile {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub locale: String,
    pub email_verified: bool,
}

pub async fn find_user(conn: &mut PgConnection, user_id: Uuid) -> Result<Option<UserProfile>, AppError> {
    Ok(sqlx::query_as!(
        UserProfile,
        r#"SELECT id, email, name, locale, email_verified_at IS NOT NULL AS "email_verified!"
           FROM identity.users WHERE id = $1"#,
        user_id
    )
    .fetch_optional(conn)
    .await?)
}

pub async fn find_users(conn: &mut PgConnection, user_ids: &[Uuid]) -> Result<Vec<UserProfile>, AppError> {
    Ok(sqlx::query_as!(
        UserProfile,
        r#"SELECT id, email, name, locale, email_verified_at IS NOT NULL AS "email_verified!"
           FROM identity.users WHERE id = ANY($1)"#,
        user_ids
    )
    .fetch_all(conn)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_emails() {
        assert_eq!(normalize_email("  Alice@Example.COM ").unwrap(), "alice@example.com");
        for invalid in ["", "alice", "a@b", "a b@c.de", "@example.com", "a@.com", "a@com."] {
            assert!(normalize_email(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn validates_names() {
        assert_eq!(clean_name("  Ada  ").unwrap(), "Ada");
        assert!(clean_name("bad\u{0}name").is_err());
        assert!(clean_name(&"x".repeat(101)).is_err());
    }
}
