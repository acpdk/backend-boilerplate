use std::{future::Future, pin::Pin, sync::Arc};

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::{AppError, AppState, Environment};

pub const SEND_MAIL_JOB: &str = "kernel.send_mail";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub to: String,
    pub subject: String,
    pub text: String,
}

pub type MailFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

pub trait Mailer: Send + Sync {
    fn send<'a>(&'a self, message: &'a Message) -> MailFuture<'a>;
}

#[derive(Clone)]
pub struct MailerService(pub Arc<dyn Mailer>);

impl std::fmt::Debug for MailerService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MailerService")
    }
}

#[derive(Debug)]
pub struct LogMailer;

impl Mailer for LogMailer {
    fn send<'a>(&'a self, message: &'a Message) -> MailFuture<'a> {
        tracing::info!(to = %message.to, subject = %message.subject, text = %message.text, "mail");
        Box::pin(async { Ok(()) })
    }
}

pub async fn queue_mail(
    state: &AppState,
    conn: &mut PgConnection,
    message: &Message,
) -> Result<(), AppError> {
    state.jobs.enqueue(conn, SEND_MAIL_JOB, message).await
}

pub(crate) async fn send_mail(state: AppState, message: Message) -> Result<(), AppError> {
    state.service::<MailerService>()?.0.send(&message).await
}

pub(crate) fn fallback(environment: Environment) -> Option<MailerService> {
    (environment != Environment::Production).then(|| MailerService(Arc::new(LogMailer)))
}
