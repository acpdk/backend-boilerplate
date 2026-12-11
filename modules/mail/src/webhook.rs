use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use kernel::{AppError, AppState, Secret};
use serde::Deserialize;
use sha2::Sha256;

use crate::{service, suppression::suppress};

const TOLERANCE_SECS: u64 = 300;

pub(crate) fn verify(
    secret: &Secret,
    id: &str,
    timestamp: &str,
    signatures: &str,
    body: &[u8],
    now: i64,
) -> bool {
    let Some(key) = secret.expose().strip_prefix("whsec_").and_then(|key| STANDARD.decode(key).ok()) else {
        return false;
    };
    let Ok(sent) = timestamp.parse::<i64>() else {
        return false;
    };
    if now.abs_diff(sent) > TOLERANCE_SECS {
        return false;
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
        return false;
    };
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    signatures
        .split(' ')
        .filter_map(|signature| signature.strip_prefix("v1,"))
        .filter_map(|signature| STANDARD.decode(signature).ok())
        .any(|signature| mac.clone().verify_slice(&signature).is_ok())
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    #[serde(default)]
    to: Vec<String>,
    bounce: Option<Bounce>,
}

#[derive(Deserialize)]
struct Bounce {
    #[serde(rename = "type")]
    kind: String,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or_default()
}

#[utoipa::path(post, path = "/webhooks/resend", tag = "mail", responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn receive(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    let secret = service(&state)?.webhook_secret.as_ref().ok_or(AppError::NotFound)?;
    let id = header(&headers, "svix-id");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if id.is_empty()
        || !verify(
            secret,
            id,
            header(&headers, "svix-timestamp"),
            header(&headers, "svix-signature"),
            &body,
            now,
        )
    {
        return Err(AppError::Unauthenticated);
    }
    let event: Event = serde_json::from_slice(&body).map_err(|error| AppError::Invalid(error.to_string()))?;
    let mut tx = state.db.begin().await?;
    let fresh = sqlx::query!("INSERT INTO mail.webhook_events (id) VALUES ($1) ON CONFLICT DO NOTHING", id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 1;
    let reason = match (event.kind.as_str(), &event.data.bounce) {
        ("email.bounced", Some(bounce)) if bounce.kind == "Permanent" => Some("bounce"),
        ("email.complained", _) => Some("complaint"),
        ("email.suppressed", _) => Some("provider"),
        _ => None,
    };
    if let (true, Some(reason)) = (fresh, reason) {
        suppress(state.vault()?, &mut tx, &event.data.to, reason).await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(format!("{id}.{timestamp}.").as_bytes());
        mac.update(body);
        format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
    }

    proptest::proptest! {
        #[test]
        fn forged_signatures_never_verify(id in ".{0,40}", timestamp in "[0-9]{0,12}", signatures in ".{0,200}", body in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let secret = Secret::new(format!("whsec_{}", STANDARD.encode(b"0123456789abcdef0123456789abcdef")));
            proptest::prop_assert!(!verify(&secret, &id, &timestamp, &signatures, &body, 1_700_000_000));
        }
    }

    #[test]
    fn rejects_extreme_timestamps_without_overflow() {
        let secret = Secret::new(format!("whsec_{}", STANDARD.encode(b"0123456789abcdef0123456789abcdef")));
        assert!(!verify(&secret, "msg_1", &i64::MIN.to_string(), "", b"", 1_700_000_000));
        assert!(!verify(&secret, "msg_1", &i64::MAX.to_string(), "", b"", -1_700_000_000));
    }

    #[test]
    fn verifies_svix_signatures() {
        let key = b"0123456789abcdef0123456789abcdef";
        let secret = Secret::new(format!("whsec_{}", STANDARD.encode(key)));
        let body = br#"{"type":"email.sent"}"#;
        let good = sign(key, "msg_1", "1700000000", body);
        assert!(verify(&secret, "msg_1", "1700000000", &format!("v1,bogus {good}"), body, 1_700_000_100));
        assert!(!verify(&secret, "msg_1", "1700000000", &good, b"tampered", 1_700_000_100));
        assert!(!verify(&secret, "msg_2", "1700000000", &good, body, 1_700_000_100));
        assert!(!verify(&secret, "msg_1", "1700000000", &good, body, 1_700_000_400));
        assert!(!verify(
            &Secret::new("whsec_other".into()),
            "msg_1",
            "1700000000",
            &good,
            body,
            1_700_000_100
        ));
    }
}
