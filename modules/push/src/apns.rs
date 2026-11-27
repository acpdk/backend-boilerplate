use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use axum::http::Method;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use kernel::{AppError, ConfigError, Env, Outbound, Secret};
use serde_json::{Value, json};

use crate::{Message, Outcome};

const PRODUCTION: &str = "api.push.apple.com";
const SANDBOX: &str = "api.sandbox.push.apple.com";
const TOKEN_LIFETIME: Duration = Duration::from_mins(40);
const GONE: &[&str] = &["BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered"];

#[derive(Debug)]
pub(crate) struct Apns {
    team_id: String,
    key_id: String,
    topic: String,
    key: EcdsaKeyPair,
    outbound: Outbound,
    cached: Mutex<Option<(String, Instant)>>,
}

impl Apns {
    pub fn from_env(env: &Env) -> Result<Option<Self>, ConfigError> {
        let Some(key) = env.secret("PUSH_APNS_KEY")? else {
            return Ok(None);
        };
        Ok(Some(Self::new(
            &key,
            env.required("PUSH_APNS_KEY_ID")?,
            env.required("PUSH_APNS_TEAM_ID")?,
            env.required("PUSH_APNS_TOPIC")?,
        )?))
    }

    fn new(key: &Secret, key_id: String, team_id: String, topic: String) -> Result<Self, ConfigError> {
        let invalid = || ConfigError::Invalid("PUSH_APNS_KEY_FILE");
        let body: String =
            key.expose().lines().filter(|line| !line.starts_with("-----")).map(str::trim).collect();
        let der = STANDARD.decode(body).map_err(|_| invalid())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(|_| invalid())?;
        let outbound = Outbound::new(&[PRODUCTION, SANDBOX]).map_err(|_| invalid())?;
        Ok(Self { team_id, key_id, topic, key, outbound, cached: Mutex::new(None) })
    }

    pub async fn send(&self, token: &str, sandbox: bool, message: &Message) -> Result<Outcome, AppError> {
        let host = if sandbox { SANDBOX } else { PRODUCTION };
        let response = self
            .outbound
            .request(Method::POST, &format!("https://{host}/3/device/{token}"))?
            .bearer_auth(self.jwt()?)
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .json(&payload(message))
            .send()
            .await
            .map_err(AppError::internal)?;
        let status = response.status().as_u16();
        let reason =
            response.json::<Value>().await.ok().and_then(|body| body["reason"].as_str().map(str::to_owned));
        let outcome = outcome(status, reason.as_deref().unwrap_or_default());
        if reason.as_deref() == Some("ExpiredProviderToken")
            && let Ok(mut cached) = self.cached.lock()
        {
            *cached = None;
        }
        Ok(outcome)
    }

    fn jwt(&self) -> Result<String, AppError> {
        if let Ok(cached) = self.cached.lock()
            && let Some((token, issued)) = cached.as_ref()
            && issued.elapsed() < TOKEN_LIFETIME
        {
            return Ok(token.clone());
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(AppError::internal)?.as_secs();
        let header = json!({ "alg": "ES256", "kid": self.key_id });
        let claims = json!({ "iss": self.team_id, "iat": now });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.key.sign(&SystemRandom::new(), signed.as_bytes()).map_err(AppError::internal)?;
        let token = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some((token.clone(), Instant::now()));
        }
        Ok(token)
    }
}

fn payload(message: &Message) -> Value {
    json!({
        "aps": { "alert": { "loc-key": message.kind }, "sound": "default" },
        "kind": message.kind,
        "id": message.id,
    })
}

fn outcome(status: u16, reason: &str) -> Outcome {
    match status {
        200 => Outcome::Sent,
        410 => Outcome::Gone,
        400 if GONE.contains(&reason) => Outcome::Gone,
        403 | 429 | 500..=599 => Outcome::Retry,
        _ => Outcome::Rejected,
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};

    use super::*;

    fn apns() -> Apns {
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            STANDARD.encode(document.as_ref())
        );
        Apns::new(&Secret::new(pem), "KEY123".into(), "TEAM123".into(), "com.example.app".into()).unwrap()
    }

    #[test]
    fn provider_token_is_signed_with_the_key_and_reused() {
        let apns = apns();
        let token = apns.jwt().unwrap();
        assert_eq!(apns.jwt().unwrap(), token);
        let parts: Vec<&str> = token.split('.').collect();
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header, json!({ "alg": "ES256", "kid": "KEY123" }));
        assert_eq!(claims["iss"], "TEAM123");
        let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, apns.key.public_key().as_ref());
        let signed = format!("{}.{}", parts[0], parts[1]);
        assert!(public.verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).is_ok());
    }

    #[test]
    fn payload_carries_only_the_kind_and_id() {
        let message = Message { kind: "privacy.export_ready".into(), id: Some("r1".into()) };
        assert_eq!(
            payload(&message),
            json!({ "aps": { "alert": { "loc-key": "privacy.export_ready" }, "sound": "default" }, "kind": "privacy.export_ready", "id": "r1" })
        );
    }

    #[test]
    fn responses_map_to_outcomes() {
        assert_eq!(outcome(200, ""), Outcome::Sent);
        assert_eq!(outcome(410, "Unregistered"), Outcome::Gone);
        assert_eq!(outcome(400, "BadDeviceToken"), Outcome::Gone);
        assert_eq!(outcome(400, "PayloadTooLarge"), Outcome::Rejected);
        assert_eq!(outcome(403, "ExpiredProviderToken"), Outcome::Retry);
        assert_eq!(outcome(429, "TooManyRequests"), Outcome::Retry);
        assert_eq!(outcome(503, ""), Outcome::Retry);
    }
}
