mod data;
mod resend;
mod suppression;
mod webhook;

use std::{sync::Arc, time::Duration};

use kernel::{
    AppError, AppState, ConfigError, Env, JobSpec, Module, Outbound, Secret, Services, StartupError, Trigger,
    mail::MailerService,
};
use sqlx::migrate::Migrator;
use utoipa_axum::{router::OpenApiRouter, routes};

pub use suppression::is_suppressed;

/// Entry points for the targets in `fuzz/`, built only by `cargo fuzz`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub fn webhook(id: &str, timestamp: &str, signatures: &str, body: &[u8]) {
        let secret = kernel::Secret::new("whsec_c2VjcmV0".to_owned());
        crate::webhook::verify(&secret, id, timestamp, signatures, body, 1_700_000_000);
    }
}

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
struct MailService {
    webhook_secret: Option<Secret>,
}

fn service(state: &AppState) -> Result<&Arc<MailService>, AppError> {
    state.service::<Arc<MailService>>()
}

#[derive(Debug)]
pub struct Mail;

impl Module for Mail {
    fn name(&self) -> &'static str {
        "mail"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        let webhook_secret = env.secret("RESEND_WEBHOOK_SECRET")?;
        match env.secret("RESEND_API_KEY")? {
            Some(api_key) => {
                let resend = resend::Resend {
                    outbound: Outbound::new(&[resend::HOST])?,
                    api_key,
                    from: env.required("MAIL_FROM")?,
                    reply_to: env.optional("MAIL_REPLY_TO")?,
                };
                services.insert(MailerService(Arc::new(resend)));
            }
            None if env.production() => return Err(ConfigError::Missing("RESEND_API_KEY_FILE").into()),
            None => {}
        }
        if env.production() && webhook_secret.is_none() {
            return Err(ConfigError::Missing("RESEND_WEBHOOK_SECRET_FILE").into());
        }
        services.insert(Arc::new(MailService { webhook_secret }));
        Ok(())
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new().routes(routes!(webhook::receive))
    }

    fn personal_data(&self) -> Option<Arc<dyn kernel::privacy::PersonalData>> {
        Some(Arc::new(data::MailData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![JobSpec::new("mail.prune_webhook_events", Trigger::Every(Duration::from_hours(24)), prune)]
    }
}

async fn prune(state: AppState, (): ()) -> Result<(), AppError> {
    sqlx::query!("DELETE FROM mail.webhook_events WHERE received_at < now() - interval '30 days'")
        .execute(&state.db)
        .await?;
    Ok(())
}
