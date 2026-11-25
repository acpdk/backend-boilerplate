use std::{future::Future, pin::Pin, sync::Arc};

use askama::Template;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{AppError, AppState, Environment};

pub const SEND_MAIL_JOB: &str = "kernel.send_mail";
pub const LOCALES: [&str; 2] = ["en", "es"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: Uuid,
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Action {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct Notice {
    pub subject: String,
    pub heading: String,
    pub paragraphs: Vec<String>,
    pub action: Option<Action>,
}

#[derive(Template)]
#[template(path = "email.html")]
struct Layout<'a> {
    locale: &'a str,
    product: &'a str,
    subject: &'a str,
    heading: &'a str,
    paragraphs: &'a [String],
    action: Option<&'a Action>,
}

impl Message {
    pub fn notice(state: &AppState, locale: &str, to: &str, notice: &Notice) -> Result<Self, AppError> {
        let product = &state.config.product_name;
        let html = Layout {
            locale,
            product,
            subject: &notice.subject,
            heading: &notice.heading,
            paragraphs: &notice.paragraphs,
            action: notice.action.as_ref(),
        }
        .render()
        .map_err(AppError::internal)?;
        let action = notice
            .action
            .as_ref()
            .map_or_else(String::new, |action| format!("\n{}: {}\n", action.label, action.url));
        let text = format!("{}\n\n{}\n{action}\n{product}\n", notice.heading, notice.paragraphs.join("\n\n"));
        Ok(Self {
            id: Uuid::now_v7(),
            to: to.to_owned(),
            subject: notice.subject.clone(),
            text,
            html: Some(html),
        })
    }
}

#[must_use]
pub fn negotiate_locale(requested: Option<&str>) -> &'static str {
    requested
        .into_iter()
        .flat_map(|value| value.split(','))
        .filter_map(|part| part.split(';').next()?.trim().split('-').next())
        .find_map(|language| LOCALES.iter().find(|locale| locale.eq_ignore_ascii_case(language)).copied())
        .unwrap_or(LOCALES[0])
}

pub type MailFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

pub trait Mailer: Send + Sync {
    fn send<'a>(&'a self, state: &'a AppState, message: &'a Message) -> MailFuture<'a>;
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
    fn send<'a>(&'a self, _: &'a AppState, message: &'a Message) -> MailFuture<'a> {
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
    state.service::<MailerService>()?.0.send(&state, &message).await
}

pub(crate) fn fallback(environment: Environment) -> Option<MailerService> {
    (environment != Environment::Production).then(|| MailerService(Arc::new(LogMailer)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    proptest::proptest! {
        #[test]
        fn negotiation_always_returns_a_supported_locale(header in ".{0,200}") {
            proptest::prop_assert!(LOCALES.contains(&negotiate_locale(Some(&header))));
        }
    }

    #[test]
    fn negotiates_supported_locales() {
        assert_eq!(negotiate_locale(Some("es-ES,es;q=0.9,en;q=0.8")), "es");
        assert_eq!(negotiate_locale(Some("fr-FR, ES;q=0.5")), "es");
        assert_eq!(negotiate_locale(Some("de")), "en");
        assert_eq!(negotiate_locale(None), "en");
    }

    #[tokio::test]
    async fn renders_escaped_notices() {
        let pool = sqlx::PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let state = testing::state(pool, []);
        let notice = Notice {
            subject: "Hello".into(),
            heading: "Hi <script>".into(),
            paragraphs: vec!["First & second".into()],
            action: Some(Action { label: "Open".into(), url: "https://app.example.com/x#token=a\"b".into() }),
        };
        let message = Message::notice(&state, "es", "ada@example.com", &notice).unwrap();
        let html = message.html.unwrap();
        assert!(html.contains("<html lang=\"es\">"));
        assert!(html.contains("Hi &#60;script&#62;") || html.contains("Hi &lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("First &#38; second") || html.contains("First &amp; second"));
        assert!(!html.contains("a\"b"));
        assert!(message.text.contains("Open: https://app.example.com/x#token=a\"b"));
        assert!(message.text.ends_with("App\n"));
    }
}
