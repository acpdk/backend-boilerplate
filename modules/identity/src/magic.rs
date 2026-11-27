use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernel::{
    AppError, AppState,
    http::{ClientIp, Json},
    token,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    account::{normalize_email, revoke_tokens, send, signed_in},
    binding, cookies,
    emails::Email,
    profile,
    service::service,
    session::{self},
};

pub(crate) const SEND_JOB: &str = "identity.send_magic_link";
const COOKIE: &str = "__Host-magic";
const TTL_SECS: f64 = 900.0;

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
    service.guard(&state, &service.signup_limit, &ClientIp(ip).bucket(), &headers, ip).await?;
    let email = normalize_email(&input.email)?;
    let binding = token::random_token();
    if service.mail_allowed(&state, &email, ip).await? {
        let mut conn = state.db.acquire().await?;
        let job = MagicRequest { email, binding: hex::encode(token::hash_token(&binding)) };
        state.jobs.enqueue(&mut conn, SEND_JOB, &job).await?;
    }
    Ok(binding::issue(&headers, StatusCode::ACCEPTED, COOKIE, &binding, 900, json!({})))
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct MagicRequest {
    email: String,
    binding: String,
}

pub(crate) async fn send_link(state: AppState, input: MagicRequest) -> Result<(), AppError> {
    let service = service(&state)?;
    let binding = hex::decode(&input.binding).map_err(AppError::internal)?;
    let mut tx = state.db.begin().await?;
    let user = sqlx::query!(
        "SELECT id, locale FROM identity.users WHERE email_index = $1 AND email_verified_at IS NOT NULL",
        profile::email_index(&state, &input.email)?
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user) = user {
        let link_token = token::random_token();
        sqlx::query!(
            "INSERT INTO identity.tokens (token_hash, user_id, purpose, binding, expires_at)
             VALUES ($1, $2, 'magic_link', $3, now() + make_interval(secs => $4))",
            token::hash_token(&link_token),
            user.id,
            binding,
            TTL_SECS
        )
        .execute(&mut *tx)
        .await?;
        let link = service.link("magic-link", &link_token);
        send(&state, &mut tx, &input.email, &user.locale, &Email::MagicLink { link }).await?;
    }
    tx.commit().await?;
    Ok(())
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
    let binding = binding::read(&headers, COOKIE).ok_or(AppError::Unauthenticated)?;
    let mut tx = state.db.begin().await?;
    let user_id = sqlx::query_scalar!(
        "DELETE FROM identity.tokens
         WHERE token_hash = $1 AND purpose = 'magic_link' AND binding = $2 AND expires_at > now() RETURNING user_id",
        token::hash_token(&input.token),
        token::hash_token(binding)
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::Unauthenticated)?;
    revoke_tokens(&mut tx, user_id, "magic_link").await?;
    let mfa = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM identity.totp WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS "mfa!""#,
        user_id
    )
    .fetch_one(&mut *tx)
    .await?;
    let token = session::create(&mut tx, service, user_id, 1, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, user_id, ip.0, "magic_link").await?;
    tx.commit().await?;
    Ok((
        cookies::set(COOKIE, "", 0),
        session::issue(&token, service, &headers, json!({ "mfa_required": mfa })),
    )
        .into_response())
}
