use std::{
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;

use crate::{AppError, ConfigError, Outbound, Secret};

const TOKEN_HOST: &str = "oauth2.googleapis.com";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const LIFETIME: Duration = Duration::from_secs(3600);
const MARGIN: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct KeyFile {
    client_email: String,
    private_key: String,
    #[serde(default)]
    project_id: String,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    expires_in: u64,
}

#[derive(Debug)]
pub struct ServiceAccount {
    email: String,
    project_id: String,
    key: RsaKeyPair,
    scope: &'static str,
    outbound: Outbound,
    cached: Mutex<Option<(Secret, Instant)>>,
}

impl ServiceAccount {
    pub fn new(key_file: &Secret, scope: &'static str, setting: &'static str) -> Result<Self, ConfigError> {
        let file: KeyFile =
            serde_json::from_str(key_file.expose()).map_err(|_| ConfigError::Invalid(setting))?;
        let key = pem_body(&file.private_key)
            .and_then(|der| RsaKeyPair::from_pkcs8(&der).ok())
            .ok_or(ConfigError::Invalid(setting))?;
        let outbound = Outbound::new(&[TOKEN_HOST]).map_err(|_| ConfigError::Invalid(setting))?;
        Ok(Self {
            email: file.client_email,
            project_id: file.project_id,
            key,
            scope,
            outbound,
            cached: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub async fn token(&self) -> Result<Secret, AppError> {
        if let Some(token) = self.cached() {
            return Ok(token);
        }
        let form = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &self.assertion()?),
        ];
        let reply: TokenReply = self
            .outbound
            .request(Method::POST, TOKEN_URL)?
            .form(&form)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AppError::internal)?
            .json()
            .await
            .map_err(AppError::internal)?;
        let token = Secret::new(reply.access_token);
        let fresh_until = Instant::now() + Duration::from_secs(reply.expires_in).saturating_sub(MARGIN);
        if let Ok(mut cached) = self.cached.lock() {
            *cached = Some((token.clone(), fresh_until));
        }
        Ok(token)
    }

    fn cached(&self) -> Option<Secret> {
        let cached = self.cached.lock().ok()?;
        cached.as_ref().filter(|(_, until)| Instant::now() < *until).map(|(token, _)| token.clone())
    }

    fn assertion(&self) -> Result<String, AppError> {
        let issued = SystemTime::now().duration_since(UNIX_EPOCH).map_err(AppError::internal)?.as_secs();
        let header = json!({ "alg": "RS256", "typ": "JWT" });
        let claims = json!({
            "iss": self.email,
            "scope": self.scope,
            "aud": TOKEN_URL,
            "iat": issued,
            "exp": issued + LIFETIME.as_secs(),
        });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), signed.as_bytes(), &mut signature)
            .map_err(AppError::internal)?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

fn pem_body(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.lines().filter(|line| !line.starts_with("-----")).map(str::trim).collect();
    STANDARD.decode(body).ok()
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::AsDer,
        rsa::KeySize,
        signature::{KeyPair, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
    };

    use super::*;

    fn key_file() -> (Secret, RsaKeyPair) {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );
        let file = json!({ "client_email": "push@example.iam.gserviceaccount.com", "private_key": pem, "project_id": "example" });
        (Secret::new(file.to_string()), pair)
    }

    #[test]
    fn signs_the_jwt_bearer_assertion_with_the_service_account_key() {
        let (file, pair) = key_file();
        let account =
            ServiceAccount::new(&file, "https://www.googleapis.com/auth/firebase.messaging", "X").unwrap();
        assert_eq!(account.project_id(), "example");
        let assertion = account.assertion().unwrap();
        let parts: Vec<&str> = assertion.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "push@example.iam.gserviceaccount.com");
        assert_eq!(claims["aud"], TOKEN_URL);
        assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 3600);
        let public = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pair.public_key().as_ref());
        let signed = format!("{}.{}", parts[0], parts[1]);
        assert!(public.verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).is_ok());
    }

    #[test]
    fn rejects_files_without_a_usable_key() {
        let bad = Secret::new(json!({ "client_email": "x", "private_key": "nope" }).to_string());
        assert!(ServiceAccount::new(&bad, "scope", "X").is_err());
        assert!(ServiceAccount::new(&Secret::new("{".to_owned()), "scope", "X").is_err());
    }
}
