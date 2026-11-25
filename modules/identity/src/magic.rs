use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernel::{
    AppError, AppState,
    http::{ClientIp, Json},
    token,
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    account::{normalize_email, send, session_response, signed_in},
    emails::Email,
    profile,
    service::service,
    session,
};

const COOKIE: &str = "__Host-magic";
const TTL_SECS: f64 = 900.0;

fn cookie(value: &str, max_age: u64) -> (header::HeaderName, HeaderValue) {
    let cookie = format!("{COOKIE}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax");
    (header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap_or_else(|_| HeaderValue::from_static("")))
}

fn binding_from(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(str::to_owned))
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    email: String,
}

#[utoipa::path(post, path = "/auth/magic-link", tag = "identity", request_body = Request, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn request(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(input): Json<Request>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    service.guard(&service.signup_limit, &ip.to_string(), &headers, ip).await?;
    let email = normalize_email(&input.email)?;
    let binding = token::random_token();
    let mut tx = state.db.begin().await?;
    let user = sqlx::query!(
        "SELECT id, locale FROM identity.users WHERE email_index = $1 AND email_verified_at IS NOT NULL",
        profile::email_index(&state, &email)?
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user) = user {
        sqlx::query!("DELETE FROM identity.tokens WHERE user_id = $1 AND purpose = 'magic_link'", user.id)
            .execute(&mut *tx)
            .await?;
        let link_token = token::random_token();
        sqlx::query!(
            "INSERT INTO identity.tokens (token_hash, user_id, purpose, binding, expires_at)
             VALUES ($1, $2, 'magic_link', $3, now() + make_interval(secs => $4))",
            token::hash_token(&link_token),
            user.id,
            token::hash_token(&binding),
            TTL_SECS
        )
        .execute(&mut *tx)
        .await?;
        let link = service.link("magic-link", &link_token);
        send(&state, &mut tx, &email, &user.locale, &Email::MagicLink { link }).await?;
    }
    tx.commit().await?;
    Ok((StatusCode::ACCEPTED, [cookie(&binding, 900)]).into_response())
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verify {
    token: String,
}

#[utoipa::path(post, path = "/auth/magic-link/verify", tag = "identity", request_body = Verify, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn verify(
    State(state): State<AppState>,
    ip: ClientIp,
    headers: HeaderMap,
    Json(input): Json<Verify>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let binding = binding_from(&headers).ok_or(AppError::Unauthenticated)?;
    let mut tx = state.db.begin().await?;
    let user_id = sqlx::query_scalar!(
        "DELETE FROM identity.tokens
         WHERE token_hash = $1 AND purpose = 'magic_link' AND binding = $2 AND expires_at > now() RETURNING user_id",
        token::hash_token(&input.token),
        token::hash_token(&binding)
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::Unauthenticated)?;
    let mfa = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM identity.totp WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS "mfa!""#,
        user_id
    )
    .fetch_one(&mut *tx)
    .await?;
    let token = session::create(&mut tx, service, user_id, 1, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, user_id, ip.0, "magic_link").await?;
    tx.commit().await?;
    let mut response = session_response(&token, service, json!({ "mfa_required": mfa }));
    let (name, value) = cookie("", 0);
    response.headers_mut().append(name, value);
    Ok(response)
}
