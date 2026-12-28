mod account;
mod app_attest;
mod apple;
mod attestation;
mod binding;
mod cookies;
mod data;
mod emails;
mod magic;
mod mfa;
mod oidc;
mod passkeys;
mod password;
mod play_integrity;
mod profile;
mod service;
mod session;

use std::{sync::Arc, time::Duration};

use kernel::{
    AppError, AppState, Broadcast, Env, JobSpec, Module, Services, StartupError, Trigger,
    http::CookielessPaths, privacy::PersonalData,
};
use sqlx::migrate::Migrator;
use utoipa_axum::{router::OpenApiRouter, routes};

pub use account::{UserRegistered, normalize_email};
pub use profile::{UserProfile, find_user, find_users};
pub use session::{Authenticated, RecentAuth, Session, SessionUser};

/// Entry points for the targets in `fuzz/`, built only by `cargo fuzz`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub fn app_attest(attestation: &[u8]) {
        // The app, challenge and time of the seed in `fuzz/seeds/app_attest`, so mutations of it reach every check.
        let app_id = "6MURL8TA57.de.vincent-haupert.apple-appattest-poc".to_owned();
        if let Some(verifier) = crate::app_attest::AppAttest::new(&[app_id], true) {
            verifier.verify(attestation, "wurzelpfropf", 1_611_404_013);
        }
    }

    pub fn id_token(token: &str) {
        crate::oidc::fuzz_claims(token);
    }
}

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
pub struct Identity;

impl Module for Identity {
    fn name(&self) -> &'static str {
        "identity"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        let broadcast = services.get::<Broadcast>().cloned().unwrap_or_default();
        let service = Arc::new(service::Service::from_env(env, broadcast.clone())?);
        let local = Arc::clone(&service);
        broadcast.subscribe("identity", move |key| local.evict(key));
        let mut cookieless = services.get::<CookielessPaths>().cloned().unwrap_or_default();
        cookieless.0.extend(
            service
                .providers
                .iter()
                .filter(|provider| provider.form_post)
                .map(|provider| oidc::callback_path(&provider.name)),
        );
        services.insert(cookieless);
        services.insert(service);
        Ok(())
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new()
            .routes(routes!(account::signup))
            .routes(routes!(account::verify_email))
            .routes(routes!(account::login))
            .routes(routes!(session::logout))
            .routes(routes!(account::reauthenticate))
            .routes(routes!(account::change_password))
            .routes(routes!(account::forgot_password))
            .routes(routes!(account::reset_password))
            .routes(routes!(session::list, session::revoke_others))
            .routes(routes!(session::revoke))
            .routes(routes!(mfa::setup, mfa::disable))
            .routes(routes!(mfa::confirm))
            .routes(routes!(mfa::verify_totp))
            .routes(routes!(mfa::verify_recovery))
            .routes(routes!(passkeys::list))
            .routes(routes!(passkeys::remove))
            .routes(routes!(passkeys::register_start))
            .routes(routes!(passkeys::register_finish))
            .routes(routes!(passkeys::login_start))
            .routes(routes!(passkeys::login_finish))
            .routes(routes!(account::me, account::update_me))
            .routes(routes!(magic::request))
            .routes(routes!(magic::verify))
            .routes(routes!(oidc::providers))
            .routes(routes!(oidc::linked))
            .routes(routes!(oidc::unlink))
            .routes(routes!(oidc::start))
            .routes(routes!(oidc::link))
            .routes(routes!(oidc::finish))
            .routes(routes!(oidc::callback))
            .routes(routes!(attestation::challenge))
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(data::IdentityData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new("identity.prune", Trigger::Every(Duration::from_secs(3600)), prune),
            JobSpec::new(account::SEND_RESET_JOB, Trigger::Manual, account::send_reset),
            JobSpec::new(magic::SEND_JOB, Trigger::Manual, magic::send_link),
        ]
    }
}

async fn prune(state: AppState, (): ()) -> Result<(), AppError> {
    let idle = service::service(&state)?.session_idle.as_secs_f64();
    let mut tx = state.db.begin().await?;
    sqlx::query!(
        "DELETE FROM identity.sessions WHERE expires_at < now() OR last_seen_at < now() - make_interval(secs => $1)",
        idle
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!("DELETE FROM identity.tokens WHERE expires_at < now()").execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM identity.ceremonies WHERE expires_at < now()").execute(&mut *tx).await?;
    sqlx::query!("DELETE FROM identity.device_challenges WHERE expires_at < now()").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
