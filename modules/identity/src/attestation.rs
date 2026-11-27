use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use kernel::{
    AppError, AppState, ConfigError, Env,
    http::{ClientIp, Json},
    token::{hash_token, random_token},
};
use serde_json::{Value, json};

use crate::{app_attest::AppAttest, play_integrity::PlayIntegrity, service::service};

pub(crate) const HEADER: &str = "x-device-attestation";

#[derive(Debug)]
pub(crate) struct Attestation {
    apple: Option<AppAttest>,
    google: Option<PlayIntegrity>,
}

impl Attestation {
    pub fn from_env(env: &Env, android_hashes: &[String]) -> Result<Option<Self>, ConfigError> {
        let app_ids: String = env.or("IDENTITY_APPLE_APP_IDS", String::new())?;
        let app_ids: Vec<String> =
            app_ids.split(',').map(str::trim).filter(|id| !id.is_empty()).map(str::to_owned).collect();
        let apple = if app_ids.is_empty() {
            None
        } else {
            Some(
                AppAttest::new(&app_ids, !env.production())
                    .ok_or(ConfigError::Invalid("IDENTITY_APPLE_APP_IDS"))?,
            )
        };
        let package: Option<String> = env.optional("IDENTITY_PLAY_INTEGRITY_PACKAGE")?;
        let google = match package {
            Some(package) => {
                let key = env
                    .secret("IDENTITY_GOOGLE_SERVICE_ACCOUNT")?
                    .ok_or(ConfigError::Missing("IDENTITY_GOOGLE_SERVICE_ACCOUNT_FILE"))?;
                Some(PlayIntegrity::new(package, android_hashes.to_vec(), &key)?)
            }
            None => None,
        };
        Ok((apple.is_some() || google.is_some()).then_some(Self { apple, google }))
    }

    pub async fn verify(&self, state: &AppState, header: &str) -> Result<bool, AppError> {
        let mut parts = header.splitn(3, ' ');
        let (Some(platform), Some(challenge), Some(proof)) = (parts.next(), parts.next(), parts.next())
        else {
            return Ok(false);
        };
        if !consume(state, challenge).await? {
            return Ok(false);
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(AppError::internal)?;
        Ok(match (platform, &self.apple, &self.google) {
            ("apple", Some(apple), _) => decode(proof).is_some_and(|bytes| {
                apple.verify(&bytes, challenge, i64::try_from(now.as_secs()).unwrap_or(i64::MAX))
            }),
            ("google", _, Some(google)) => {
                google.verify(proof, challenge, i64::try_from(now.as_millis()).unwrap_or(i64::MAX)).await
            }
            _ => false,
        })
    }
}

fn decode(proof: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(proof.trim_end_matches('=')).ok().or_else(|| STANDARD.decode(proof).ok())
}

async fn consume(state: &AppState, challenge: &str) -> Result<bool, AppError> {
    let found = sqlx::query_scalar!(
        r#"DELETE FROM identity.device_challenges WHERE challenge_hash = $1 AND expires_at > now() RETURNING true AS "found!""#,
        hash_token(challenge)
    )
    .fetch_optional(&state.db)
    .await?;
    Ok(found.is_some())
}

#[utoipa::path(post, path = "/auth/device-challenge", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn challenge(State(state): State<AppState>, ip: ClientIp) -> Result<Json<Value>, AppError> {
    let service = service(&state)?;
    if service.attestation.is_none() {
        return Err(AppError::NotFound);
    }
    service.device_challenge_limit.hit(&ip.bucket())?;
    let challenge = random_token();
    sqlx::query!(
        "INSERT INTO identity.device_challenges (challenge_hash, expires_at) VALUES ($1, now() + interval '5 minutes')",
        hash_token(&challenge)
    )
    .execute(&state.db)
    .await?;
    Ok(Json(json!({ "challenge": challenge })))
}
