use axum::{extract::State, http::StatusCode};
use identity::Authenticated;
use kernel::{
    AppError, AppState, db,
    http::Json,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde::Deserialize;
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::{TOKEN, service};

pub(crate) const APNS: &str = "apns";
pub(crate) const FCM: &str = "fcm";
const MAX_TOKEN: usize = 4096;

#[derive(Debug, Deserialize, ToSchema)]
pub(crate) struct Registration {
    platform: String,
    token: String,
    #[serde(default)]
    sandbox: bool,
}

fn valid_token(platform: &str, token: &str) -> bool {
    let shaped = match platform {
        APNS => token.len() >= 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
        _ => token.bytes().all(|byte| byte.is_ascii_graphic()),
    };
    !token.is_empty() && token.len() <= MAX_TOKEN && shaped
}

#[utoipa::path(put, path = "/push/device", tag = "push", request_body = Registration, responses((status = 204, description = "Registered"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn register(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
    Json(input): Json<Registration>,
) -> Result<StatusCode, AppError> {
    if !service(&state)?.supports(&input.platform) {
        return Err(AppError::NotFound);
    }
    if !valid_token(&input.platform, &input.token) {
        return Err(AppError::Invalid("token is not a device token for this platform".into()));
    }
    let vault = state.vault()?;
    let index = vault.blind_index(&format!("{}:{}", input.platform, input.token));
    let sealed = vault.encrypt(session.user_id, TOKEN, &input.token).await?;
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    sqlx::query!("SELECT push.release_token($1)", index).execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM push.devices WHERE session_id = $1", session.session_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "INSERT INTO push.devices (user_id, session_id, platform, sandbox, token_index, token) VALUES ($1, $2, $3, $4, $5, $6)",
        session.user_id,
        session.session_id,
        input.platform,
        input.sandbox && input.platform == APNS,
        index,
        sealed
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/push/device", tag = "push", responses((status = 204, description = "Removed"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn unregister(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<StatusCode, AppError> {
    let mut tx = db::user_tx(&state.db, session.user_id).await?;
    sqlx::query!("DELETE FROM push.devices WHERE session_id = $1", session.session_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug)]
pub(crate) struct DeviceData;

impl PersonalData for DeviceData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "push",
            categories: &["push notification token of each signed-in app"],
            purpose: "Notify the person when something they asked for is ready",
            legal_basis: "Consent (GDPR Art. 6(1)(a)), given through the device's notification permission",
            retention: "Until sign-out, session expiry, the provider reporting the token invalid, or account erasure",
            processors: &["Apple Push Notification service", "Google Firebase Cloud Messaging"],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            let Subject::User(user_id) = subject else {
                return Ok(Value::Null);
            };
            let mut tx = db::user_tx(&state.db, user_id).await?;
            let rows = sqlx::query!(
                "SELECT platform, created_at FROM push.devices WHERE user_id = $1 ORDER BY created_at",
                user_id
            )
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            let devices: Vec<Value> = rows
                .iter()
                .map(|row| json!({ "platform": row.platform, "registered_at": row.created_at }))
                .collect();
            Ok(json!({ "devices": devices }))
        })
    }

    fn erase<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async move {
            if let Subject::User(user_id) = subject {
                let mut tx = db::user_tx(&state.db, user_id).await?;
                sqlx::query!("DELETE FROM push.devices WHERE user_id = $1", user_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_must_match_the_platform_shape() {
        let apns = "a".repeat(64);
        assert!(valid_token(APNS, &apns));
        assert!(!valid_token(APNS, "zz"));
        assert!(!valid_token(APNS, &"g".repeat(64)));
        assert!(valid_token(FCM, "fcm-token:APA91b_x"));
        assert!(!valid_token(FCM, "with space"));
        assert!(!valid_token(FCM, ""));
        assert!(!valid_token(FCM, &"a".repeat(MAX_TOKEN + 1)));
    }
}
