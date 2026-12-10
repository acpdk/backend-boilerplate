use axum::http::Method;
use hmac::{Hmac, KeyInit, Mac};
use kernel::{AppError, Outbound, Secret};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

pub(crate) const LIVE_HOST: &str = "api.paddle.com";
pub(crate) const SANDBOX_HOST: &str = "sandbox-api.paddle.com";
const TOLERANCE_SECS: u64 = 60;

#[derive(Debug)]
pub(crate) struct Paddle {
    pub outbound: Outbound,
    pub api_key: Secret,
    pub host: &'static str,
}

impl Paddle {
    pub async fn call(
        &self,
        method: Method,
        path_or_url: &str,
        body: Option<&Value>,
    ) -> Result<Value, AppError> {
        let url = if path_or_url.starts_with("https://") {
            path_or_url.to_owned()
        } else {
            format!("https://{}{path_or_url}", self.host)
        };
        let mut request = self
            .outbound
            .request(method, &url)?
            .bearer_auth(self.api_key.expose())
            .header("Paddle-Version", "1");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(AppError::internal)?;
        let status = response.status();
        if !status.is_success() {
            return Err(AppError::internal(format!("paddle responded {status}")));
        }
        response.json().await.map_err(AppError::internal)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Subscription {
    pub id: String,
    pub status: String,
    pub customer_id: String,
    #[serde(default)]
    pub custom_data: Option<Value>,
    #[serde(default)]
    pub items: Vec<Item>,
    pub current_billing_period: Option<Period>,
    pub scheduled_change: Option<ScheduledChange>,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Item {
    #[serde(default)]
    pub status: String,
    pub price: Price,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Price {
    pub id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Period {
    #[serde(with = "time::serde::rfc3339")]
    pub ends_at: OffsetDateTime,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScheduledChange {
    pub action: String,
    #[serde(with = "time::serde::rfc3339")]
    pub effective_at: OffsetDateTime,
}

impl Subscription {
    pub fn org_id(&self) -> Option<Uuid> {
        self.custom_data.as_ref()?.get("org_id")?.as_str().and_then(|id| Uuid::try_parse(id).ok())
    }

    pub fn checkout_token(&self) -> Option<&str> {
        self.custom_data.as_ref()?.get("checkout_token")?.as_str()
    }

    pub fn price_ids(&self) -> Vec<String> {
        self.items.iter().filter(|item| item.status != "inactive").map(|item| item.price.id.clone()).collect()
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct Envelope {
    pub event_id: String,
    pub event_type: String,
    pub occurred_at: String,
    pub data: Value,
}

impl Envelope {
    pub fn occurred_at(&self) -> Result<OffsetDateTime, AppError> {
        OffsetDateTime::parse(&self.occurred_at, &Rfc3339)
            .map_err(|error| AppError::Invalid(error.to_string()))
    }
}

pub(crate) fn verify(secret: &Secret, header: &str, body: &[u8], now: i64) -> bool {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in header.split(';') {
        match part.trim().split_once('=') {
            Some(("ts", value)) => timestamp = Some(value),
            Some(("h1", value)) => signatures.push(value),
            _ => {}
        }
    }
    let Some(timestamp) = timestamp else {
        return false;
    };
    if timestamp.parse::<i64>().map_or(true, |sent| now.abs_diff(sent) > TOLERANCE_SECS) {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.expose().as_bytes()) else {
        return false;
    };
    mac.update(timestamp.as_bytes());
    mac.update(b":");
    mac.update(body);
    signatures
        .into_iter()
        .filter_map(|signature| hex::decode(signature).ok())
        .any(|signature| mac.clone().verify_slice(&signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{timestamp}:").as_bytes());
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    proptest::proptest! {
        #[test]
        fn forged_headers_never_verify(header in ".{0,300}", body in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            proptest::prop_assert!(!verify(&Secret::new("pdl_ntfset_test".into()), &header, &body, 1_700_000_000));
        }
    }

    #[test]
    fn rejects_extreme_timestamps_without_overflow() {
        let secret = Secret::new("pdl_ntfset_test".into());
        assert!(!verify(&secret, &format!("ts={}", i64::MIN), b"", 1_700_000_000));
        assert!(!verify(&secret, &format!("ts={}", i64::MAX), b"", -1_700_000_000));
    }

    #[test]
    fn verifies_paddle_signatures() {
        let secret = Secret::new("pdl_ntfset_test".into());
        let body = br#"{"event_id":"evt_1"}"#;
        let signature = sign("pdl_ntfset_test", "1700000000", body);
        let header = format!("ts=1700000000;h1={signature}");
        assert!(verify(&secret, &header, body, 1_700_000_030));
        assert!(verify(&secret, &format!("ts=1700000000;h1=00ff;h1={signature}"), body, 1_700_000_000));
        assert!(!verify(&secret, &header, b"{}", 1_700_000_000));
        assert!(!verify(&secret, &header, body, 1_700_000_100));
        assert!(!verify(&secret, &format!("h1={signature}"), body, 1_700_000_000));
        assert!(!verify(&Secret::new("other".into()), &header, body, 1_700_000_000));
    }

    #[test]
    fn reads_subscription_fields() {
        let org = Uuid::now_v7();
        let subscription: Subscription = serde_json::from_value(serde_json::json!({
            "id": "sub_1", "status": "active", "customer_id": "ctm_1",
            "custom_data": { "org_id": org.to_string() },
            "items": [
                { "status": "active", "quantity": 1, "price": { "id": "pri_a", "product_id": "pro_a" } },
                { "status": "inactive", "quantity": 1, "price": { "id": "pri_b", "product_id": "pro_b" } }
            ],
            "current_billing_period": { "starts_at": "2026-11-01T00:00:00Z", "ends_at": "2026-12-01T00:00:00Z" },
            "scheduled_change": null,
            "updated_at": "2026-11-25T10:00:00.123Z"
        }))
        .unwrap();
        assert_eq!(subscription.org_id(), Some(org));
        assert_eq!(subscription.price_ids(), ["pri_a"]);
    }
}
