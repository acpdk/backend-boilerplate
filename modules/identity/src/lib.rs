mod account;
mod data;
mod emails;
mod mfa;
mod passkeys;
mod password;
mod profile;
mod service;
mod session;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    routing::{delete, get, post},
};
use kernel::{
    AppError, AppState, Env, JobSpec, Module, Services, StartupError, Trigger, privacy::PersonalData,
};
use sqlx::migrate::Migrator;

pub use account::{UserRegistered, normalize_email};
pub use profile::{UserProfile, find_user, find_users};
pub use session::{Authenticated, RecentAuth, Session, SessionUser};

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
pub struct Identity;

impl Module for Identity {
    fn name(&self) -> &'static str {
        "identity"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        services.insert(Arc::new(service::Service::from_env(env)?));
        Ok(())
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> Router<AppState> {
        Router::new()
            .route("/auth/signup", post(account::signup))
            .route("/auth/verify-email", post(account::verify_email))
            .route("/auth/login", post(account::login))
            .route("/auth/logout", post(session::logout))
            .route("/auth/reauthenticate", post(account::reauthenticate))
            .route("/auth/password", post(account::change_password))
            .route("/auth/password/forgot", post(account::forgot_password))
            .route("/auth/password/reset", post(account::reset_password))
            .route("/auth/sessions", get(session::list).delete(session::revoke_others))
            .route("/auth/sessions/{id}", delete(session::revoke))
            .route("/auth/totp", post(mfa::setup).delete(mfa::disable))
            .route("/auth/totp/confirm", post(mfa::confirm))
            .route("/auth/mfa/totp", post(mfa::verify_totp))
            .route("/auth/mfa/recovery", post(mfa::verify_recovery))
            .route("/auth/passkeys", get(passkeys::list))
            .route("/auth/passkeys/{id}", delete(passkeys::remove))
            .route("/auth/passkeys/register/start", post(passkeys::register_start))
            .route("/auth/passkeys/register/finish", post(passkeys::register_finish))
            .route("/auth/passkeys/login/start", post(passkeys::login_start))
            .route("/auth/passkeys/login/finish", post(passkeys::login_finish))
            .route("/me", get(account::me).patch(account::update_me))
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(data::IdentityData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![JobSpec::new("identity.prune", Trigger::Every(Duration::from_secs(3600)), prune)]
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
    tx.commit().await?;
    Ok(())
}
