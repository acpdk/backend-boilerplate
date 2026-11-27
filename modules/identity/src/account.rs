use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernel::{
    AppError, AppState, Event,
    audit::{self, Entry},
    db,
    http::ip_prefix,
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
    binding, cookies,
    emails::Email,
    password::{check_policy, reject_breached},
    profile,
    service::{Service, service},
    session::{self, Authenticated, RecentAuth},
};

const SIGNUP_COOKIE: &str = "__Host-signup";
const SIGNUP_MAX_AGE: u64 = 86_400;

pub(crate) const SEND_RESET_JOB: &str = "identity.send_reset";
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

fn signup_binding(headers: &HeaderMap) -> String {
    binding::read(headers, SIGNUP_COOKIE)
        .filter(|value| {
            value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .map_or_else(token::random_token, str::to_owned)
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
    binding: Option<&str>,
    ttl_secs: f64,
) -> Result<String, AppError> {
    let token = token::random_token();
    sqlx::query!(
        "INSERT INTO identity.tokens (token_hash, user_id, purpose, binding, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
        token::hash_token(&token),
        user_id,
        purpose,
        binding.map(token::hash_token),
        ttl_secs
    )
    .execute(conn)
    .await?;
    Ok(token)
}

async fn consume_token(conn: &mut PgConnection, token: &str, purpose: &str) -> Result<Uuid, AppError> {
    let user_id = sqlx::query_scalar!(
        "DELETE FROM identity.tokens WHERE token_hash = $1 AND purpose = $2 AND expires_at > now() RETURNING user_id",
        token::hash_token(token),
        purpose
    )
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| AppError::Invalid("invalid or expired token".into()))?;
    revoke_tokens(conn, user_id, purpose).await?;
    Ok(user_id)
}

pub(crate) async fn revoke_tokens(
    conn: &mut PgConnection,
    user_id: Uuid,
    purpose: &str,
) -> Result<(), AppError> {
    sqlx::query!("DELETE FROM identity.tokens WHERE user_id = $1 AND purpose = $2", user_id, purpose)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ResetRequest {
    email: String,
}

pub(crate) async fn send_reset(state: AppState, input: ResetRequest) -> Result<(), AppError> {
    let service = service(&state)?;
    let mut tx = state.db.begin().await?;
    let user = sqlx::query!(
        "SELECT id, locale FROM identity.users WHERE email_index = $1",
        profile::email_index(&state, &input.email)?
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user) = user {
        let token = issue_token(&mut tx, user.id, RESET_PASSWORD, None, RESET_TTL_SECS).await?;
        let link = service.link("reset-password", &token);
        send(&state, &mut tx, &input.email, &user.locale, &Email::ResetPassword { link }).await?;
    }
    tx.commit().await?;
    Ok(())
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

pub(crate) async fn alert(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    action: &str,
    email: &Email,
) -> Result<(), AppError> {
    audit::record(conn, Entry { action, actor: Some(user_id), ..Entry::default() }).await?;
    let user = profile::require(state, conn, user_id).await?;
    send(state, conn, &user.email, &user.locale, email).await
}

pub(crate) async fn signed_in(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
    ip: std::net::IpAddr,
    method: &str,
) -> Result<(), AppError> {
    db::scope_user(conn, user_id).await?;
    let network = ip_prefix(ip);
    let known = sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM kernel.audit_log
             WHERE actor_id = $1 AND org_id IS NULL AND ip_prefix = $2 AND action IN ('identity.signup', 'identity.login')
           ) AS "known!""#,
        user_id,
        network
    )
    .fetch_one(&mut *conn)
    .await?;
    let entry = Entry {
        action: "identity.login",
        actor: Some(user_id),
        target: Some(method.to_owned()),
        ip: Some(ip),
        ..Entry::default()
    };
    audit::record(conn, entry).await?;
    if !known {
        let user = profile::require(state, conn, user_id).await?;
        send(state, conn, &user.email, &user.locale, &Email::NewSignIn { network }).await?;
    }
    Ok(())
}

fn locale(requested: Option<&str>, headers: &HeaderMap) -> &'static str {
    let accept = headers.get(axum::http::header::ACCEPT_LANGUAGE).and_then(|value| value.to_str().ok());
    negotiate_locale(requested.or(accept))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signup {
    email: String,
    password: String,
    #[serde(default)]
    name: String,
    locale: Option<String>,
}

#[utoipa::path(post, path = "/auth/signup", tag = "identity", request_body = Signup, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn signup(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<Signup>,
) -> Result<Response, AppError> {
    let locale = locale(input.locale.as_deref(), &headers);
    let service = service(&state)?;
    service.guard(&state, &service.signup_limit, &ClientIp(ip).bucket(), &headers, ip).await?;
    let email = normalize_email(&input.email)?;
    let name = clean_name(&input.name)?;
    check_policy(&input.password, &email, false, &service.product)?;
    reject_breached(service.breach_check.as_ref(), &input.password).await?;
    let hash = service.hasher.hash(input.password).await?;
    let new_id = Uuid::now_v7();
    let binding = signup_binding(&headers);
    let notify = service.mail_allowed(&state, &email, ip).await?;
    let sealed = profile::seal(&state, new_id, &email, &name).await?;
    let mut tx = state.db.begin().await?;
    let created = sqlx::query_scalar!(
        "INSERT INTO identity.users (id, email_index, email_sealed, name_sealed, locale) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (email_index) DO NOTHING RETURNING id",
        new_id,
        sealed.index,
        sealed.email,
        sealed.name,
        locale
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user_id) = created {
        sqlx::query!("INSERT INTO identity.passwords (user_id, hash) VALUES ($1, $2)", user_id, hash)
            .execute(&mut *tx)
            .await?;
        if notify {
            let token = issue_token(&mut tx, user_id, VERIFY_EMAIL, Some(&binding), VERIFY_TTL_SECS).await?;
            let link = service.link("verify-email", &token);
            send(&state, &mut tx, &email, locale, &Email::ConfirmAddress { link }).await?;
        }
        state.jobs.publish(&mut tx, &UserRegistered { user_id }).await?;
        audit::record(
            &mut tx,
            Entry { action: "identity.signup", actor: Some(user_id), ip: Some(ip), ..Entry::default() },
        )
        .await?;
    } else {
        state.vault()?.shred(new_id).await?;
        if notify {
            let link = service.page("reset-password");
            send(&state, &mut tx, &email, locale, &Email::SignupAttempt { link }).await?;
        }
    }
    tx.commit().await?;
    Ok(binding::issue(&headers, StatusCode::ACCEPTED, SIGNUP_COOKIE, &binding, SIGNUP_MAX_AGE, json!({})))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenInput {
    token: String,
}

#[utoipa::path(post, path = "/auth/verify-email", tag = "identity", request_body = TokenInput, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn verify_email(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<TokenInput>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let binding = binding::read(&headers, SIGNUP_COOKIE).map(token::hash_token);
    let mut tx = state.db.begin().await?;
    let claimed = sqlx::query!(
        r#"DELETE FROM identity.tokens WHERE token_hash = $1 AND purpose = $2 AND expires_at > now()
           RETURNING user_id, coalesce(binding = $3, false) AS "bound!""#,
        token::hash_token(&input.token),
        VERIFY_EMAIL,
        binding
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Invalid("invalid or expired token".into()))?;
    let user_id = claimed.user_id;
    revoke_tokens(&mut tx, user_id, VERIFY_EMAIL).await?;
    let first = sqlx::query_scalar!(
        "UPDATE identity.users SET email_verified_at = now() WHERE id = $1 AND email_verified_at IS NULL RETURNING id",
        user_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .is_some();
    if !claimed.bound {
        if first {
            sqlx::query!("DELETE FROM identity.passwords WHERE user_id = $1", user_id)
                .execute(&mut *tx)
                .await?;
            session::revoke_all(&mut tx, service, user_id, None).await?;
        }
        tx.commit().await?;
        let body = Json(json!({ "login_required": true }));
        return Ok((cookies::set(SIGNUP_COOKIE, "", 0), body).into_response());
    }
    let token = session::create(&mut tx, service, user_id, 1, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, user_id, ip.0, "email_link").await?;
    tx.commit().await?;
    let body = json!({ "mfa_required": false });
    Ok((cookies::set(SIGNUP_COOKIE, "", 0), session::issue(&token, service, &headers, body)).into_response())
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credentials {
    email: String,
    password: String,
}

#[utoipa::path(post, path = "/auth/login", tag = "identity", request_body = Credentials, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn login(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    service.guard(&state, &service.login_limit, &ip.bucket(), &headers, ip.0).await?;
    let email = normalize_email(&input.email).unwrap_or_default();
    let local = format!("{email}|{}", ip.bucket());
    if service.login_failures.record(&state, &local).await? > service.login_failures.limit() {
        return Err(AppError::RateLimited { retry_after_secs: 900 });
    }
    let total = service.account_failures.record(&state, &email).await?;
    if service.challenges() && total > service.account_failures.limit() {
        service.challenge(&state, &headers, ip.0).await?;
    }
    let account = sqlx::query!(
        r#"SELECT u.id, u.locale, u.email_verified_at IS NOT NULL AS "verified!", p.hash AS "hash?",
             EXISTS (SELECT 1 FROM identity.totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS "mfa!"
           FROM identity.users u LEFT JOIN identity.passwords p ON p.user_id = u.id
           WHERE u.email_index = $1"#,
        profile::email_index(&state, &email)?
    )
    .fetch_optional(&state.db)
    .await?;
    let hash = account.as_ref().and_then(|account| account.hash.clone());
    let verification = service.hasher.verify(input.password.clone(), hash).await?;
    let account = match account {
        Some(account) if verification.valid => account,
        other => {
            if let Some(known) = &other {
                let mut conn = state.db.acquire().await?;
                let entry = Entry {
                    action: "identity.login_failed",
                    actor: Some(known.id),
                    ip: Some(ip.0),
                    ..Entry::default()
                };
                audit::record(&mut conn, entry).await?;
            }
            if let Some(locked) = other.filter(|_| total == service.account_failures.limit()) {
                let mut conn = state.db.acquire().await?;
                let link = service.page("reset-password");
                send(&state, &mut conn, &email, &locked.locale, &Email::AccountLocked { link }).await?;
            }
            return Err(AppError::Unauthenticated);
        }
    };
    service.login_failures.reset(&state, &local).await?;
    let mut tx = state.db.begin().await?;
    if !account.verified {
        let binding = signup_binding(&headers);
        if service.mail_allowed(&state, &email, ip.0).await? {
            let token =
                issue_token(&mut tx, account.id, VERIFY_EMAIL, Some(&binding), VERIFY_TTL_SECS).await?;
            let link = service.link("verify-email", &token);
            send(&state, &mut tx, &email, &account.locale, &Email::ConfirmAddress { link }).await?;
        }
        tx.commit().await?;
        let cookie = cookies::set(SIGNUP_COOKIE, &binding, SIGNUP_MAX_AGE);
        return Ok((cookie, AppError::Conflict("email address not verified".into())).into_response());
    }
    if verification.outdated {
        let hash = service.hasher.hash(input.password).await?;
        sqlx::query!("UPDATE identity.passwords SET hash = $2 WHERE user_id = $1", account.id, hash)
            .execute(&mut *tx)
            .await?;
    }
    let token = session::create(&mut tx, service, account.id, 1, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, account.id, ip.0, "password").await?;
    tx.commit().await?;
    Ok(session::issue(&token, service, &headers, json!({ "mfa_required": account.mfa })))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordInput {
    password: String,
}

#[utoipa::path(post, path = "/auth/reauthenticate", tag = "identity", request_body = PasswordInput, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn reauthenticate(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<PasswordInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    service.mfa_attempts.hit(&state, &session.user_id.to_string()).await?;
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

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailInput {
    email: String,
}

#[utoipa::path(post, path = "/auth/password/forgot", tag = "identity", request_body = EmailInput, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn forgot_password(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<EmailInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    service.guard(&state, &service.signup_limit, &ClientIp(ip).bucket(), &headers, ip).await?;
    let email = normalize_email(&input.email)?;
    if service.mail_allowed(&state, &email, ip).await? {
        let mut conn = state.db.acquire().await?;
        state.jobs.enqueue(&mut conn, SEND_RESET_JOB, &ResetRequest { email }).await?;
    }
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResetInput {
    token: String,
    password: String,
}

#[utoipa::path(post, path = "/auth/password/reset", tag = "identity", request_body = ResetInput, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn reset_password(
    State(state): State<AppState>,
    Json(input): Json<ResetInput>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    let mut tx = state.db.begin().await?;
    let user_id = consume_token(&mut tx, &input.token, RESET_PASSWORD).await?;
    let mfa = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM identity.totp WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS "mfa!""#,
        user_id
    )
    .fetch_one(&mut *tx)
    .await?;
    let user = profile::require(&state, &mut tx, user_id).await?;
    check_policy(&input.password, &user.email, mfa, &service.product)?;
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
    revoke_tokens(&mut tx, user_id, VERIFY_EMAIL).await?;
    alert(&state, &mut tx, user_id, "identity.password_reset", &Email::PasswordReset).await?;
    tx.commit().await?;
    service.clear_second_factor(&state, user_id).await?;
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

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangePassword {
    current_password: Option<String>,
    new_password: String,
}

#[utoipa::path(post, path = "/auth/password", tag = "identity", request_body = ChangePassword, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn change_password(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Json(input): Json<ChangePassword>,
) -> Result<StatusCode, AppError> {
    let service = service(&state)?;
    let mut conn = state.db.acquire().await?;
    let user = profile::require(&state, &mut conn, session.user_id).await?;
    let stored =
        sqlx::query_scalar!("SELECT hash FROM identity.passwords WHERE user_id = $1", session.user_id)
            .fetch_optional(&mut *conn)
            .await?;
    drop(conn);
    if let Some(hash) = stored {
        service.mfa_attempts.hit(&state, &session.user_id.to_string()).await?;
        let current = input.current_password.unwrap_or_default();
        if !service.hasher.verify(current, Some(hash)).await?.valid {
            return Err(AppError::Unauthenticated);
        }
    }
    check_policy(&input.new_password, &user.email, session.mfa_enabled, &service.product)?;
    reject_breached(service.breach_check.as_ref(), &input.new_password).await?;
    let hash = service.hasher.hash(input.new_password).await?;
    let mut tx = state.db.begin().await?;
    store_password(&mut tx, session.user_id, &hash).await?;
    session::revoke_all(&mut tx, service, session.user_id, Some(session.session_id)).await?;
    alert(&state, &mut tx, session.user_id, "identity.password_changed", &Email::PasswordChanged).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, utoipa::ToSchema)]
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

#[utoipa::path(get, path = "/me", tag = "identity", responses((status = 200, body = Me), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn me(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Me>, AppError> {
    let mut conn = state.db.acquire().await?;
    let created_at =
        sqlx::query_scalar!("SELECT created_at FROM identity.users WHERE id = $1", session.user_id)
            .fetch_one(&mut *conn)
            .await?;
    let user = profile::require(&state, &mut conn, session.user_id).await?;
    Ok(Json(Me {
        id: user.id,
        email: user.email,
        name: user.name,
        locale: user.locale,
        email_verified: session.email_verified,
        mfa_enabled: session.mfa_enabled,
        created_at,
    }))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateMe {
    name: Option<String>,
    locale: Option<String>,
}

#[utoipa::path(patch, path = "/me", tag = "identity", request_body = UpdateMe, responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn update_me(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<UpdateMe>,
) -> Result<StatusCode, AppError> {
    let name = match input.name.as_deref().map(clean_name).transpose()? {
        Some(name) => Some(state.vault()?.encrypt(session.user_id, profile::NAME, &name).await?),
        None => None,
    };
    if input.locale.as_deref().is_some_and(|locale| !LOCALES.contains(&locale)) {
        return Err(AppError::Invalid(format!("locale must be one of {}", LOCALES.join(", "))));
    }
    sqlx::query!(
        "UPDATE identity.users SET name_sealed = coalesce($2, name_sealed), locale = coalesce($3, locale) WHERE id = $1",
        session.user_id,
        name,
        input.locale
    )
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn session_response(token: &str, service: &Service, headers: &HeaderMap, body: Value) -> Response {
    session::issue(token, service, headers, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        #[test]
        fn normalization_is_idempotent(raw in ".{0,300}") {
            if let Ok(email) = normalize_email(&raw) {
                proptest::prop_assert_eq!(normalize_email(&email).ok(), Some(email.clone()));
                proptest::prop_assert!(!email.chars().any(char::is_whitespace));
            }
        }

        #[test]
        fn names_never_panic(raw in ".{0,300}") {
            let _ = clean_name(&raw);
        }
    }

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
