use std::{sync::Arc, time::Duration};

use kernel::{AppError, AppState, Env, Outbound, RateLimiter, StartupError};
use moka::sync::Cache;
use url::Url;
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::{password::Hasher, session::SessionUser};

const HIBP_HOST: &str = "api.pwnedpasswords.com";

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
    pub account_failures: RateLimiter,
    pub mfa_attempts: RateLimiter,
}

impl Service {
    pub fn from_env(env: &Env) -> Result<Self, StartupError> {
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
        let webauthn = WebauthnBuilder::new(&rp_id, &origin_url)
            .and_then(|builder| builder.rp_name(&product).build())
            .map_err(|_| kernel::ConfigError::Invalid("APP_PUBLIC_ORIGIN"))?;
        let minutes = |n: u64| Duration::from_secs(n * 60);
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
            account_failures: RateLimiter::new(10, minutes(15)),
            mfa_attempts: RateLimiter::new(5, minutes(5)),
        })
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
