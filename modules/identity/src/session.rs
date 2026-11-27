use std::net::IpAddr;

use axum::{
    Json,
    extract::{FromRequestParts, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use kernel::{
    AppError, AppState,
    audit::{self, Entry},
    http::{ClientIp, ip_prefix},
    token,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    cookies,
    service::{Service, service},
};

const COOKIE: &str = "__Host-session";
const BEARER_PREFIX: &str = "ss_";
const TRANSPORT_HEADER: &str = "x-session-transport";
const STEP_UP_WINDOW: time::Duration = time::Duration::minutes(10);

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub aal: i16,
    pub authenticated_at: OffsetDateTime,
    pub mfa_enabled: bool,
    pub email_verified: bool,
    pub(crate) token_hash: Vec<u8>,
}

impl SessionUser {
    pub fn require_recent(&self) -> Result<(), AppError> {
        if OffsetDateTime::now_utc() - self.authenticated_at > STEP_UP_WINDOW {
            return Err(AppError::StepUpRequired);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Client {
    pub user_agent: String,
    pub ip_prefix: String,
}

impl Client {
    pub fn from(headers: &HeaderMap, ip: IpAddr) -> Self {
        let user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect();
        Self { user_agent, ip_prefix: ip_prefix(ip) }
    }
}

pub(crate) async fn create(
    conn: &mut PgConnection,
    service: &Service,
    user_id: Uuid,
    aal: i16,
    client: &Client,
) -> Result<String, AppError> {
    let token = token::random_token();
    sqlx::query!(
        "INSERT INTO identity.sessions (user_id, token_hash, aal, expires_at, user_agent, ip_prefix)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5, $6)",
        user_id,
        token::hash_token(&token),
        aal,
        service.session_absolute.as_secs_f64(),
        client.user_agent,
        client.ip_prefix
    )
    .execute(conn)
    .await?;
    Ok(token)
}

pub(crate) async fn elevate(
    conn: &mut PgConnection,
    service: &Service,
    session: &SessionUser,
) -> Result<String, AppError> {
    let token = token::random_token();
    sqlx::query!(
        "UPDATE identity.sessions SET aal = greatest(aal, 2), authenticated_at = now(), token_hash = $2 WHERE id = $1",
        session.session_id,
        token::hash_token(&token)
    )
    .execute(&mut *conn)
    .await?;
    service.forget_session_on_commit(conn, &session.token_hash).await?;
    Ok(token)
}

pub(crate) async fn refresh_authentication(
    conn: &mut PgConnection,
    service: &Service,
    session: &SessionUser,
) -> Result<(), AppError> {
    sqlx::query!("UPDATE identity.sessions SET authenticated_at = now() WHERE id = $1", session.session_id)
        .execute(&mut *conn)
        .await?;
    service.forget_session_on_commit(conn, &session.token_hash).await?;
    Ok(())
}

pub(crate) async fn revoke_all(
    conn: &mut PgConnection,
    service: &Service,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> Result<(), AppError> {
    let hashes = sqlx::query_scalar!(
        "DELETE FROM identity.sessions WHERE user_id = $1 AND id IS DISTINCT FROM $2 RETURNING token_hash",
        user_id,
        keep
    )
    .fetch_all(&mut *conn)
    .await?;
    for hash in hashes {
        service.forget_session_on_commit(conn, &hash).await?;
    }
    Ok(())
}

fn set_cookie(
    token: &str,
    service: &Service,
) -> axum::response::AppendHeaders<[(header::HeaderName, HeaderValue); 1]> {
    cookies::set(COOKIE, token, service.session_absolute.as_secs())
}

pub(crate) fn issue(token: &str, service: &Service, headers: &HeaderMap, mut body: Value) -> Response {
    if wants_bearer(headers) {
        body["session_token"] = Value::String(format!("{BEARER_PREFIX}{token}"));
        return Json(body).into_response();
    }
    (set_cookie(token, service), Json(body)).into_response()
}

fn wants_bearer(headers: &HeaderMap) -> bool {
    headers.get(TRANSPORT_HEADER).is_some_and(|value| value == "bearer")
        && !headers.contains_key("sec-fetch-site")
        && !headers.contains_key(header::ORIGIN)
}

fn token_from(parts: &Parts) -> Option<&str> {
    bearer_token(&parts.headers).or_else(|| cookies::get(&parts.headers, COOKIE))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .strip_prefix(BEARER_PREFIX)
        .filter(|token| !token.is_empty())
}

async fn resolve(state: &AppState, token: &str) -> Result<Option<SessionUser>, AppError> {
    let service = service(state)?;
    let hash = token::hash_token(token);
    if let Some(session) = service.sessions.get(&hash) {
        return Ok(Some(session));
    }
    let ticket = service.generation.ticket();
    let row = sqlx::query!(
        r#"UPDATE identity.sessions AS s SET last_seen_at = now()
           FROM identity.users AS u
           WHERE s.token_hash = $1 AND u.id = s.user_id
             AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(secs => $2)
           RETURNING s.id, s.user_id, s.aal, s.authenticated_at,
             u.email_verified_at IS NOT NULL AS "email_verified!",
             EXISTS (SELECT 1 FROM identity.totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL)
               AS "mfa_enabled!""#,
        hash,
        service.session_idle.as_secs_f64()
    )
    .fetch_optional(&state.db)
    .await?;
    let session = row.map(|row| SessionUser {
        session_id: row.id,
        user_id: row.user_id,
        aal: row.aal,
        authenticated_at: row.authenticated_at,
        mfa_enabled: row.mfa_enabled,
        email_verified: row.email_verified,
        token_hash: hash.clone(),
    });
    if let Some(session) = &session {
        service.sessions.insert(hash.clone(), session.clone());
        if service.generation.changed(ticket) {
            service.sessions.invalidate(&hash);
        }
    }
    Ok(session)
}

#[derive(Debug, Clone)]
pub struct Session(pub SessionUser);

impl FromRequestParts<AppState> for Session {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = token_from(parts).ok_or(AppError::Unauthenticated)?;
        resolve(state, token).await?.map(Self).ok_or(AppError::Unauthenticated)
    }
}

#[derive(Debug, Clone)]
pub struct Authenticated(pub SessionUser);

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Session(session) = Session::from_request_parts(parts, state).await?;
        if session.mfa_enabled && session.aal < 2 {
            return Err(AppError::MfaRequired);
        }
        Ok(Self(session))
    }
}

#[derive(Debug, Clone)]
pub struct RecentAuth(pub SessionUser);

impl FromRequestParts<AppState> for RecentAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Authenticated(session) = Authenticated::from_request_parts(parts, state).await?;
        session.require_recent()?;
        Ok(Self(session))
    }
}

#[utoipa::path(post, path = "/auth/logout", tag = "identity", responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn logout(
    State(state): State<AppState>,
    Session(session): Session,
) -> Result<Response, AppError> {
    let mut tx = state.db.begin().await?;
    sqlx::query!("DELETE FROM identity.sessions WHERE id = $1", session.session_id).execute(&mut *tx).await?;
    audit::record(
        &mut tx,
        Entry { action: "identity.logout", actor: Some(session.user_id), ..Entry::default() },
    )
    .await?;
    tx.commit().await?;
    service(&state)?.forget_session(&session.token_hash);
    Ok((StatusCode::NO_CONTENT, cookies::set(COOKIE, "", 0)).into_response())
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct Device {
    id: Uuid,
    current: bool,
    user_agent: String,
    ip_prefix: String,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    last_seen_at: OffsetDateTime,
}

#[utoipa::path(get, path = "/auth/sessions", tag = "identity", responses((status = 200, body = Vec<Device>), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn list(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<Device>>, AppError> {
    let devices = sqlx::query_as!(
        Device,
        r#"SELECT id, id = $2 AS "current!", user_agent, ip_prefix, created_at, last_seen_at
           FROM identity.sessions WHERE user_id = $1 AND expires_at > now() ORDER BY last_seen_at DESC"#,
        session.user_id,
        session.session_id
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(devices))
}

#[utoipa::path(delete, path = "/auth/sessions/{id}", tag = "identity", params(("id" = uuid::Uuid, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn revoke(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let hash = sqlx::query_scalar!(
        "DELETE FROM identity.sessions WHERE id = $1 AND user_id = $2 RETURNING token_hash",
        id,
        session.user_id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;
    let mut conn = state.db.acquire().await?;
    let entry = Entry {
        action: "identity.session_revoked",
        actor: Some(session.user_id),
        target: Some(id.to_string()),
        ..Entry::default()
    };
    audit::record(&mut conn, entry).await?;
    service(&state)?.forget_session(&hash);
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/auth/sessions", tag = "identity", responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn revoke_others(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<StatusCode, AppError> {
    let mut conn = state.db.acquire().await?;
    revoke_all(&mut conn, service(&state)?, session.user_id, Some(session.session_id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn client(headers: &HeaderMap, ClientIp(ip): ClientIp) -> Client {
    Client::from(headers, ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_addresses() {
        assert_eq!(ip_prefix("203.0.113.77".parse().unwrap()), "203.0.113.0/24");
        assert_eq!(ip_prefix("2001:db8:abcd:12::1".parse().unwrap()), "2001:db8:abcd::/48");
    }

    proptest::proptest! {
        #[test]
        fn cookie_parsing_never_panics(cookie in "[ -~]{0,300}") {
            let request = axum::http::Request::builder().header(header::COOKIE, cookie).body(()).unwrap();
            let (parts, ()) = request.into_parts();
            let _ = token_from(&parts);
        }
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn bearer_transport_is_only_for_clients_without_browser_headers() {
        assert!(wants_bearer(&headers(&[(TRANSPORT_HEADER, "bearer")])));
        assert!(!wants_bearer(&headers(&[])));
        assert!(!wants_bearer(&headers(&[(TRANSPORT_HEADER, "cookie")])));
        assert!(!wants_bearer(&headers(&[(TRANSPORT_HEADER, "bearer"), ("sec-fetch-site", "same-origin")])));
        assert!(!wants_bearer(&headers(&[
            (TRANSPORT_HEADER, "bearer"),
            ("origin", "https://app.example.com")
        ])));
    }

    #[test]
    fn reads_session_bearer_but_not_api_keys() {
        assert_eq!(bearer_token(&headers(&[("authorization", "Bearer ss_abc123")])), Some("abc123"));
        assert_eq!(bearer_token(&headers(&[("authorization", "Bearer sk_live_abc")])), None);
        assert_eq!(bearer_token(&headers(&[("authorization", "Bearer ss_")])), None);
        assert_eq!(bearer_token(&headers(&[("authorization", "Basic ss_abc")])), None);
    }

    proptest::proptest! {
        #[test]
        fn authorization_parsing_never_panics(value in "[ -~]{0,300}") {
            let mut map = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_str(&value) {
                map.insert(header::AUTHORIZATION, value);
            }
            let _ = bearer_token(&map);
        }
    }

    #[test]
    fn reads_session_cookie() {
        let request = axum::http::Request::builder()
            .header(header::COOKIE, "theme=dark; __Host-session=abc123; other=1")
            .body(())
            .unwrap();
        let (parts, ()) = request.into_parts();
        assert_eq!(token_from(&parts), Some("abc123"));
    }
}
