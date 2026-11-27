use std::{sync::Arc, time::Duration};

use std::net::IpAddr;

use axum::http::{HeaderMap, Method};
use kernel::{
    AppError, AppState, Broadcast, Env, Generation, Outbound, RateLimiter, Secret, SharedLimiter,
    StartupError,
};
use moka::sync::Cache;
use serde_json::{Value, json};
use url::Url;
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::{attestation::Attestation, oidc::Provider, password::Hasher, session::SessionUser};

const HIBP_HOST: &str = "api.pwnedpasswords.com";
const TURNSTILE_HOST: &str = "challenges.cloudflare.com";

#[derive(Debug)]
pub(crate) struct Turnstile {
    secret: Secret,
    outbound: Outbound,
}

impl Turnstile {
    async fn verify(&self, token: &str, ip: IpAddr) -> bool {
        let body = json!({ "secret": self.secret.expose(), "response": token, "remoteip": ip.to_string() });
        let url = format!("https://{TURNSTILE_HOST}/turnstile/v0/siteverify");
        let Ok(request) = self.outbound.request(Method::POST, &url) else {
            return false;
        };
        match request.json(&body).send().await {
            Ok(response) => response.json::<Value>().await.is_ok_and(|value| value["success"] == true),
            Err(error) => {
                tracing::warn!(%error, "turnstile verification unavailable");
                false
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct Service {
    pub origin: String,
    pub product: String,
    pub session_idle: Duration,
    pub session_absolute: Duration,
    pub hasher: Hasher,
    pub breach_check: Option<Outbound>,
    pub webauthn: Webauthn,
    pub sessions: Cache<Vec<u8>, SessionUser>,
    pub signup_limit: RateLimiter,
    pub login_limit: RateLimiter,
    pub login_failures: SharedLimiter,
    pub account_failures: SharedLimiter,
    pub mfa_attempts: SharedLimiter,
    mfa_daily: SharedLimiter,
    mail_local: SharedLimiter,
    mail_global: SharedLimiter,
    pub turnstile: Option<Turnstile>,
    pub attestation: Option<Attestation>,
    pub device_challenge_limit: RateLimiter,
    pub providers: Vec<Provider>,
    broadcast: Broadcast,
    pub generation: Generation,
}

impl Service {
    pub fn from_env(env: &Env, broadcast: Broadcast) -> Result<Self, StartupError> {
        let origin: String = env.required("APP_PUBLIC_ORIGIN")?;
        let origin_url =
            Url::parse(&origin).map_err(|_| kernel::ConfigError::Invalid("APP_PUBLIC_ORIGIN"))?;
        let rp_id =
            origin_url.host_str().ok_or(kernel::ConfigError::Invalid("APP_PUBLIC_ORIGIN"))?.to_owned();
        let product: String = env.or("APP_PRODUCT_NAME", "App".to_owned())?;
        let pepper = env.secret("IDENTITY_PASSWORD_PEPPER")?;
        if env.production() && pepper.is_none() {
            return Err(kernel::ConfigError::Missing("IDENTITY_PASSWORD_PEPPER_FILE").into());
        }
        let hasher = Hasher::new(
            env.or("IDENTITY_ARGON2_MEMORY_KIB", 65_536)?,
            env.or("IDENTITY_ARGON2_ITERATIONS", 3)?,
            pepper,
        )?;
        let breach_check =
            if env.or("IDENTITY_BREACH_CHECK", true)? { Some(Outbound::new(&[HIBP_HOST])?) } else { None };
        let android: String = env.or("IDENTITY_ANDROID_APK_KEY_HASHES", String::new())?;
        let android_hashes: Vec<String> =
            android.split(',').map(str::trim).filter(|hash| !hash.is_empty()).map(str::to_owned).collect();
        let android = android_origins(&android)?;
        let attestation = Attestation::from_env(env, &android_hashes)?;
        let webauthn = WebauthnBuilder::new(&rp_id, &origin_url)
            .map(|builder| android.iter().fold(builder, WebauthnBuilder::append_allowed_origin))
            .and_then(|builder| builder.rp_name(&product).build())
            .map_err(|_| kernel::ConfigError::Invalid("APP_PUBLIC_ORIGIN"))?;
        let minutes = |n: u64| Duration::from_secs(n * 60);
        let turnstile = env
            .secret("IDENTITY_TURNSTILE_SECRET")?
            .map(|secret| Outbound::new(&[TURNSTILE_HOST]).map(|outbound| Turnstile { secret, outbound }))
            .transpose()?;
        if env.production() && turnstile.is_none() {
            return Err(kernel::ConfigError::Missing("IDENTITY_TURNSTILE_SECRET_FILE").into());
        }
        let cache_secs: u64 = env.or("IDENTITY_SESSION_CACHE_SECS", 10)?;
        let capacity = if cache_secs == 0 { 0 } else { 100_000 };
        Ok(Self {
            origin: origin_url.origin().ascii_serialization(),
            session_idle: minutes(60 * env.or("IDENTITY_SESSION_IDLE_HOURS", 168)?),
            session_absolute: minutes(60 * env.or("IDENTITY_SESSION_ABSOLUTE_HOURS", 720)?),
            product,
            hasher,
            breach_check,
            webauthn,
            sessions: Cache::builder()
                .time_to_live(Duration::from_secs(cache_secs.max(1)))
                .max_capacity(capacity)
                .build(),
            signup_limit: RateLimiter::new(10, minutes(60)),
            login_limit: RateLimiter::new(30, minutes(5)),
            login_failures: SharedLimiter::new("login", 10, minutes(15)),
            account_failures: SharedLimiter::new("account", 50, minutes(15)),
            mfa_attempts: SharedLimiter::new("mfa", 5, minutes(5)),
            mfa_daily: SharedLimiter::new("mfa_daily", 30, minutes(1440)),
            mail_local: SharedLimiter::new("mail", 5, minutes(60)),
            mail_global: SharedLimiter::new("mail_global", 20, minutes(60)),
            turnstile,
            attestation,
            device_challenge_limit: RateLimiter::new(30, minutes(5)),
            providers: Provider::all_from_env(env)?,
            broadcast,
            generation: Generation::default(),
        })
    }

    pub async fn guard(
        &self,
        state: &AppState,
        limiter: &RateLimiter,
        key: &str,
        headers: &HeaderMap,
        ip: IpAddr,
    ) -> Result<(), AppError> {
        let count = limiter.record(key);
        if count > limiter.limit() {
            return Err(AppError::RateLimited { retry_after_secs: 60 });
        }
        if self.challenges() && count > limiter.limit() / 2 {
            return self.challenge(state, headers, ip).await;
        }
        Ok(())
    }

    pub async fn mail_allowed(&self, state: &AppState, email: &str, ip: IpAddr) -> Result<bool, AppError> {
        let network = kernel::http::ip_prefix(ip);
        if self.mail_local.record(state, &format!("{email}|{network}")).await? > self.mail_local.limit() {
            return Ok(false);
        }
        if self.mail_global.record(state, email).await? <= self.mail_global.limit() {
            return Ok(true);
        }
        let user = sqlx::query_scalar!(
            "SELECT id FROM identity.users WHERE email_index = $1",
            crate::profile::email_index(state, email)?
        )
        .fetch_optional(&state.db)
        .await?;
        let Some(user_id) = user else {
            return Ok(false);
        };
        let mut tx = kernel::db::user_tx(&state.db, user_id).await?;
        let known = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM kernel.audit_log WHERE actor_id = $1 AND org_id IS NULL AND ip_prefix = $2
                   AND action IN ('identity.signup', 'identity.login')
               ) AS "known!""#,
            user_id,
            network
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(known)
    }

    pub async fn clear_second_factor(&self, state: &AppState, user_id: uuid::Uuid) -> Result<(), AppError> {
        let key = user_id.to_string();
        self.mfa_attempts.reset(state, &key).await?;
        self.mfa_daily.reset(state, &key).await
    }

    pub async fn second_factor_attempt(&self, state: &AppState, user_id: uuid::Uuid) -> Result<(), AppError> {
        let key = user_id.to_string();
        self.mfa_attempts.hit(state, &key).await?;
        self.mfa_daily.hit(state, &key).await?;
        Ok(())
    }

    pub fn forget_session(&self, hash: &[u8]) {
        let key = hex::encode(hash);
        self.evict(Some(&key));
        self.broadcast.send("identity", &key);
    }

    pub async fn forget_session_on_commit(
        &self,
        conn: &mut sqlx::PgConnection,
        hash: &[u8],
    ) -> Result<(), AppError> {
        let key = hex::encode(hash);
        self.evict(Some(&key));
        Broadcast::send_on_commit(conn, "identity", &key).await?;
        Ok(())
    }

    pub fn evict(&self, key: Option<&str>) {
        self.generation.bump();
        match key.and_then(|key| hex::decode(key).ok()) {
            Some(hash) => self.sessions.invalidate(&hash),
            None => self.sessions.invalidate_all(),
        }
    }

    pub fn challenges(&self) -> bool {
        self.turnstile.is_some() || self.attestation.is_some()
    }

    pub async fn challenge(&self, state: &AppState, headers: &HeaderMap, ip: IpAddr) -> Result<(), AppError> {
        if !self.challenges() {
            return Err(AppError::RateLimited { retry_after_secs: 900 });
        }
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        if let (Some(turnstile), Some(token)) = (&self.turnstile, header("x-turnstile-token"))
            && turnstile.verify(token, ip).await
        {
            return Ok(());
        }
        if let (Some(attestation), Some(proof)) = (&self.attestation, header(crate::attestation::HEADER))
            && attestation.verify(state, proof).await?
        {
            return Ok(());
        }
        Err(AppError::ChallengeRequired)
    }

    pub fn provider(&self, name: &str) -> Result<&Provider, AppError> {
        self.providers.iter().find(|provider| provider.name == name).ok_or(AppError::NotFound)
    }

    pub fn page(&self, path: &str) -> String {
        format!("{}/{path}", self.origin)
    }

    pub fn link(&self, path: &str, token: &str) -> String {
        format!("{}/{path}#token={token}", self.origin)
    }
}

pub(crate) fn service(state: &AppState) -> Result<&Arc<Service>, AppError> {
    state.service::<Arc<Service>>()
}

fn android_origins(hashes: &str) -> Result<Vec<Url>, kernel::ConfigError> {
    hashes
        .split(',')
        .map(str::trim)
        .filter(|hash| !hash.is_empty())
        .map(|hash| {
            let valid =
                hash.len() == 43 && hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            valid
                .then(|| Url::parse(&format!("android:apk-key-hash:{hash}")).ok())
                .flatten()
                .ok_or(kernel::ConfigError::Invalid("IDENTITY_ANDROID_APK_KEY_HASHES"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_origins_accept_sha256_hashes_only() {
        let hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let origins = android_origins(&format!(" {hash} ,,")).unwrap();
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0].as_str(), format!("android:apk-key-hash:{hash}"));
        assert_eq!(android_origins("").unwrap(), Vec::<Url>::new());
        assert!(android_origins("short").is_err());
        assert!(android_origins(&format!("{hash}=")).is_err());
    }
}
