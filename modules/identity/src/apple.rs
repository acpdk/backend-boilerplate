use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use kernel::{AppError, ConfigError, Env, Secret};
use serde::Deserialize;
use serde_json::json;

pub(crate) const ISSUER: &str = "https://appleid.apple.com";
pub(crate) const AUTH_URL: &str = "https://appleid.apple.com/auth/authorize";
pub(crate) const TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
pub(crate) const REVOKE_URL: &str = "https://appleid.apple.com/auth/revoke";
const LIFETIME_SECS: u64 = 300;
const MAX_NAME: usize = 100;

#[derive(Debug)]
pub(crate) enum ClientSecret {
    Static(Secret),
    Apple(AppleKey),
}

impl ClientSecret {
    pub fn value(&self, client_id: &str) -> Result<String, AppError> {
        match self {
            Self::Static(secret) => Ok(secret.expose().to_owned()),
            Self::Apple(key) => key.client_secret(client_id),
        }
    }
}

#[derive(Debug)]
pub(crate) struct AppleKey {
    team_id: String,
    key_id: String,
    key: EcdsaKeyPair,
}

impl AppleKey {
    pub fn from_env(env: &Env) -> Result<Option<Self>, ConfigError> {
        let Some(pem) = env.secret("IDENTITY_OIDC_APPLE_KEY")? else {
            return Ok(None);
        };
        let invalid = || ConfigError::Invalid("IDENTITY_OIDC_APPLE_KEY_FILE");
        let body: String =
            pem.expose().lines().filter(|line| !line.starts_with("-----")).map(str::trim).collect();
        let der = STANDARD.decode(body).map_err(|_| invalid())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).map_err(|_| invalid())?;
        Ok(Some(Self {
            team_id: env.required("IDENTITY_OIDC_APPLE_TEAM_ID")?,
            key_id: env.required("IDENTITY_OIDC_APPLE_KEY_ID")?,
            key,
        }))
    }

    fn client_secret(&self, client_id: &str) -> Result<String, AppError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(AppError::internal)?.as_secs();
        let header = json!({ "alg": "ES256", "kid": self.key_id });
        let claims = json!({ "iss": self.team_id, "iat": now, "exp": now + LIFETIME_SECS, "aud": ISSUER, "sub": client_id });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.key.sign(&SystemRandom::new(), signed.as_bytes()).map_err(AppError::internal)?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref())))
    }
}

#[derive(Deserialize)]
struct User {
    name: Option<Name>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Name {
    first_name: Option<String>,
    last_name: Option<String>,
}

pub(crate) fn full_name(user: &str) -> Option<String> {
    let name = serde_json::from_str::<User>(user).ok()?.name?;
    tidy_name(&[name.first_name, name.last_name].into_iter().flatten().collect::<Vec<_>>().join(" "))
}

/// A display name from a provider, without control characters and cut to the profile limit.
pub(crate) fn tidy_name(raw: &str) -> Option<String> {
    let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.chars().take(MAX_NAME).collect())
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};
    use serde_json::Value;

    use super::*;

    #[test]
    fn client_secret_is_an_es256_jwt_for_the_client() {
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref()).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let apple = AppleKey { team_id: "TEAM123456".into(), key_id: "KEY1234567".into(), key };
        let secret = apple.client_secret("com.example.app").unwrap();
        let parts: Vec<&str> = secret.split('.').collect();
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header, json!({ "alg": "ES256", "kid": "KEY1234567" }));
        assert_eq!(claims["iss"], "TEAM123456");
        assert_eq!(claims["sub"], "com.example.app");
        assert_eq!(claims["aud"], ISSUER);
        assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), LIFETIME_SECS);
        let signed = format!("{}.{}", parts[0], parts[1]);
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public);
        assert!(verifier.verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).is_ok());
    }

    #[test]
    fn reads_the_name_apple_sends_once() {
        assert_eq!(
            full_name(r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"a@b.c"}"#).as_deref(),
            Some("Ada Lovelace")
        );
        assert_eq!(full_name(r#"{"name":{"firstName":"Ada"}}"#).as_deref(), Some("Ada"));
        assert_eq!(full_name(r#"{"email":"a@b.c"}"#), None);
        assert_eq!(full_name("not json"), None);
        assert_eq!(full_name(r#"{"name":{"firstName":"A\u0000da\n"}}"#).as_deref(), Some("Ada"));
        assert_eq!(
            full_name(&format!(r#"{{"name":{{"firstName":"{}"}}}}"#, "a".repeat(500))).map(|name| name.len()),
            Some(MAX_NAME)
        );
    }
}
