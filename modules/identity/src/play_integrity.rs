use axum::http::Method;
use kernel::{AppError, ConfigError, Outbound, Secret, google::ServiceAccount};
use serde_json::{Value, json};

const HOST: &str = "playintegrity.googleapis.com";
const SCOPE: &str = "https://www.googleapis.com/auth/playintegrity";
const SETTING: &str = "IDENTITY_GOOGLE_SERVICE_ACCOUNT_FILE";
const MAX_AGE_MS: i64 = 10 * 60 * 1000;

#[derive(Debug)]
pub(crate) struct PlayIntegrity {
    package: String,
    certificates: Vec<String>,
    account: ServiceAccount,
    outbound: Outbound,
}

impl PlayIntegrity {
    pub fn new(package: String, certificates: Vec<String>, key_file: &Secret) -> Result<Self, ConfigError> {
        if certificates.is_empty() {
            return Err(ConfigError::Missing("IDENTITY_ANDROID_APK_KEY_HASHES"));
        }
        Ok(Self {
            package,
            certificates,
            account: ServiceAccount::new(key_file, SCOPE, SETTING)?,
            outbound: Outbound::new(&[HOST]).map_err(|_| ConfigError::Invalid(SETTING))?,
        })
    }

    pub async fn verify(&self, token: &str, challenge: &str, now_ms: i64) -> bool {
        match self.decode(token).await {
            Ok(verdict) => self.accepts(&verdict, challenge, now_ms),
            Err(error) => {
                tracing::warn!(%error, "play integrity verification unavailable");
                false
            }
        }
    }

    async fn decode(&self, token: &str) -> Result<Value, AppError> {
        let url = format!("https://{HOST}/v1/{}:decodeIntegrityToken", self.package);
        let access = self.account.token().await?;
        let reply: Value = self
            .outbound
            .request(Method::POST, &url)?
            .bearer_auth(access.expose())
            .json(&json!({ "integrity_token": token }))
            .send()
            .await
            .map_err(AppError::internal)?
            .error_for_status()
            .map_err(AppError::internal)?
            .json()
            .await
            .map_err(AppError::internal)?;
        Ok(reply["tokenPayloadExternal"].clone())
    }

    fn accepts(&self, verdict: &Value, challenge: &str, now_ms: i64) -> bool {
        let request = &verdict["requestDetails"];
        let app = &verdict["appIntegrity"];
        let issued = request["timestampMillis"].as_str().and_then(|millis| millis.parse::<i64>().ok());
        let fresh = issued.is_some_and(|issued| (now_ms - issued).abs() <= MAX_AGE_MS);
        let signed_by_us = app["certificateSha256Digest"].as_array().is_some_and(|digests| {
            digests.iter().filter_map(Value::as_str).any(|digest| {
                self.certificates
                    .iter()
                    .any(|known| known.trim_end_matches('=') == digest.trim_end_matches('='))
            })
        });
        let genuine_device = verdict["deviceIntegrity"]["deviceRecognitionVerdict"]
            .as_array()
            .is_some_and(|labels| labels.iter().any(|label| label == "MEETS_DEVICE_INTEGRITY"));
        request["requestPackageName"] == self.package.as_str()
            && request["requestHash"] == challenge
            && fresh
            && app["appRecognitionVerdict"] == "PLAY_RECOGNIZED"
            && app["packageName"] == self.package.as_str()
            && signed_by_us
            && genuine_device
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::{AsDer, Pkcs8V1Der},
        rsa::KeySize,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};

    use super::*;

    const DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const NOW: i64 = 1_800_000_000_000;

    fn verifier() -> PlayIntegrity {
        let pair = aws_lc_rs::signature::RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = AsDer::<Pkcs8V1Der>::as_der(&pair).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );
        let key = json!({ "client_email": "integrity@example.iam.gserviceaccount.com", "private_key": pem });
        PlayIntegrity::new(
            "com.example.app".to_owned(),
            vec![DIGEST.to_owned()],
            &Secret::new(key.to_string()),
        )
        .unwrap()
    }

    fn verdict() -> Value {
        json!({
            "requestDetails": { "requestPackageName": "com.example.app", "requestHash": "challenge", "timestampMillis": NOW.to_string() },
            "appIntegrity": { "appRecognitionVerdict": "PLAY_RECOGNIZED", "packageName": "com.example.app", "certificateSha256Digest": [DIGEST] },
            "deviceIntegrity": { "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"] },
        })
    }

    #[test]
    fn accepts_a_recognized_app_on_a_genuine_device_for_the_challenge() {
        assert!(verifier().accepts(&verdict(), "challenge", NOW + 1000));
    }

    #[test]
    fn rejects_every_failing_signal() {
        let verifier = verifier();
        assert!(!verifier.accepts(&verdict(), "another", NOW));
        assert!(!verifier.accepts(&verdict(), "challenge", NOW + MAX_AGE_MS + 1));
        let changes = [
            ("/appIntegrity/appRecognitionVerdict", json!("UNRECOGNIZED_VERSION")),
            ("/appIntegrity/packageName", json!("com.example.other")),
            ("/appIntegrity/certificateSha256Digest", json!(["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"])),
            ("/deviceIntegrity/deviceRecognitionVerdict", json!(["MEETS_BASIC_INTEGRITY"])),
            ("/deviceIntegrity/deviceRecognitionVerdict", json!([])),
            ("/requestDetails/requestPackageName", json!("com.example.other")),
        ];
        for (path, value) in changes {
            let mut altered = verdict();
            *altered.pointer_mut(path).unwrap() = value;
            assert!(!verifier.accepts(&altered, "challenge", NOW), "{path}");
        }
        assert!(!verifier.accepts(&json!(null), "challenge", NOW));
    }
}
