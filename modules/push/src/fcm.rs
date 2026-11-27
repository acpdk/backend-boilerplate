use axum::http::Method;
use kernel::{AppError, ConfigError, Env, Outbound, google::ServiceAccount};
use serde_json::{Value, json};

use crate::{Message, Outcome};

const HOST: &str = "fcm.googleapis.com";
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const SETTING: &str = "PUSH_FCM_SERVICE_ACCOUNT_FILE";

#[derive(Debug)]
pub(crate) struct Fcm {
    account: ServiceAccount,
    outbound: Outbound,
}

impl Fcm {
    pub fn from_env(env: &Env) -> Result<Option<Self>, ConfigError> {
        let Some(key) = env.secret("PUSH_FCM_SERVICE_ACCOUNT")? else {
            return Ok(None);
        };
        let account = ServiceAccount::new(&key, SCOPE, SETTING)?;
        if account.project_id().is_empty() {
            return Err(ConfigError::Invalid(SETTING));
        }
        let outbound = Outbound::new(&[HOST]).map_err(|_| ConfigError::Invalid(SETTING))?;
        Ok(Some(Self { account, outbound }))
    }

    pub async fn send(&self, token: &str, message: &Message) -> Result<Outcome, AppError> {
        let url = format!("https://{HOST}/v1/projects/{}/messages:send", self.account.project_id());
        let access = self.account.token().await?;
        let response = self
            .outbound
            .request(Method::POST, &url)?
            .bearer_auth(access.expose())
            .json(&payload(token, message))
            .send()
            .await
            .map_err(AppError::internal)?;
        Ok(outcome(response.status().as_u16()))
    }
}

fn payload(token: &str, message: &Message) -> Value {
    let mut data = json!({ "kind": message.kind });
    if let Some(id) = &message.id {
        data["id"] = json!(id);
    }
    json!({ "message": { "token": token, "data": data, "android": { "priority": "high" } } })
}

fn outcome(status: u16) -> Outcome {
    match status {
        200 => Outcome::Sent,
        404 => Outcome::Gone,
        401 | 403 | 429 | 500..=599 => Outcome::Retry,
        _ => Outcome::Rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_a_data_message_with_the_kind_and_id() {
        let message = Message { kind: "privacy.export_ready".into(), id: Some("r1".into()) };
        assert_eq!(
            payload("t1", &message),
            json!({ "message": { "token": "t1", "data": { "kind": "privacy.export_ready", "id": "r1" }, "android": { "priority": "high" } } })
        );
        let bare = Message { kind: "x".into(), id: None };
        assert_eq!(payload("t1", &bare)["message"]["data"], json!({ "kind": "x" }));
    }

    #[test]
    fn responses_map_to_outcomes() {
        assert_eq!(outcome(200), Outcome::Sent);
        assert_eq!(outcome(404), Outcome::Gone);
        assert_eq!(outcome(400), Outcome::Rejected);
        assert_eq!(outcome(401), Outcome::Retry);
        assert_eq!(outcome(503), Outcome::Retry);
    }
}
