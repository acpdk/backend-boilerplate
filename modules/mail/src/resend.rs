use axum::http::{Method, StatusCode};
use kernel::{
    AppError, AppState, Outbound, Secret,
    mail::{MailFuture, Mailer, Message},
};
use serde_json::{Value, json};

use crate::suppression::is_suppressed;

pub(crate) const HOST: &str = "api.resend.com";

#[derive(Debug)]
pub(crate) struct Resend {
    pub outbound: Outbound,
    pub api_key: Secret,
    pub from: String,
    pub reply_to: Option<String>,
}

impl Resend {
    fn payload(&self, message: &Message) -> Value {
        let mut payload = json!({
            "from": self.from,
            "to": [message.to],
            "subject": message.subject,
            "text": message.text,
        });
        if let Some(html) = &message.html {
            payload["html"] = json!(html);
        }
        if let Some(reply_to) = &self.reply_to {
            payload["reply_to"] = json!(reply_to);
        }
        payload
    }

    async fn deliver(&self, state: &AppState, message: &Message) -> Result<(), AppError> {
        let mut conn = state.db.acquire().await?;
        if is_suppressed(state.vault()?, &mut conn, &message.to).await? {
            tracing::info!(message_id = %message.id, "recipient suppressed, mail skipped");
            return Ok(());
        }
        drop(conn);
        let response = self
            .outbound
            .request(Method::POST, &format!("https://{HOST}/emails"))?
            .bearer_auth(self.api_key.expose())
            .header("Idempotency-Key", message.id.to_string())
            .json(&self.payload(message))
            .send()
            .await
            .map_err(AppError::internal)?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) {
            tracing::error!(message_id = %message.id, %status, "resend rejected mail permanently, not retrying");
            return Ok(());
        }
        tracing::warn!(message_id = %message.id, %status, "resend rejected mail, retrying");
        Err(AppError::internal(format!("resend responded {status}")))
    }
}

impl Mailer for Resend {
    fn send<'a>(&'a self, state: &'a AppState, message: &'a Message) -> MailFuture<'a> {
        Box::pin(self.deliver(state, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_resend_payload() {
        let resend = Resend {
            outbound: Outbound::new(&[HOST]).unwrap(),
            api_key: Secret::new("re_test".into()),
            from: "App <no-reply@example.com>".into(),
            reply_to: Some("support@example.com".into()),
        };
        let message = Message {
            id: uuid::Uuid::now_v7(),
            to: "ada@example.com".into(),
            subject: "Hi".into(),
            text: "Hello".into(),
            html: Some("<p>Hello</p>".into()),
        };
        let payload = resend.payload(&message);
        assert_eq!(payload["to"], json!(["ada@example.com"]));
        assert_eq!(payload["html"], "<p>Hello</p>");
        assert_eq!(payload["reply_to"], "support@example.com");
        assert_eq!(payload["from"], "App <no-reply@example.com>");
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn skips_suppressed_recipients_without_calling_resend(db: sqlx::PgPool) {
        let vault = kernel::Vault::new(db.clone(), &[1; 32], [2; 32]).unwrap();
        let mut conn = db.acquire().await.unwrap();
        crate::suppression::suppress(&vault, &mut conn, &["ada@example.com".into()], "bounce").await.unwrap();
        drop(conn);
        let resend = Resend {
            outbound: Outbound::new(&[]).unwrap(),
            api_key: Secret::new("re_test".into()),
            from: "App <no-reply@example.com>".into(),
            reply_to: None,
        };
        let mut state = kernel::testing::state(db, []);
        let mut services = kernel::Services::default();
        services.insert(std::sync::Arc::new(vault));
        state.services = std::sync::Arc::new(services);
        let message = |to: &str| Message {
            id: uuid::Uuid::now_v7(),
            to: to.into(),
            subject: "Hi".into(),
            text: "Hello".into(),
            html: None,
        };
        assert!(resend.deliver(&state, &message("ADA@example.com")).await.is_ok());
        assert!(resend.deliver(&state, &message("bob@example.com")).await.is_err());
    }
}
