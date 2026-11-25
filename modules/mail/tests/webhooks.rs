#![allow(clippy::unwrap_used)]

use axum::http::{Method, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use kernel::testing::{self, TestApp};
use mail::{Mail, is_suppressed};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::PgPool;

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const SECRET: &str = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

async fn app(db: PgPool) -> TestApp {
    testing::app(db, vec![Box::new(Mail)], &[("RESEND_WEBHOOK_SECRET", SECRET)]).await
}

fn signature(id: &str, timestamp: &str, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(KEY).unwrap();
    mac.update(format!("{id}.{timestamp}.{body}").as_bytes());
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

async fn deliver(app: &TestApp, id: &str, event: &Value, timestamp: i64) -> StatusCode {
    let body = event.to_string();
    let timestamp = timestamp.to_string();
    let signature = signature(id, &timestamp, &body);
    app.send(
        Method::POST,
        "/api/v1/webhooks/resend",
        Some(event.clone()),
        None,
        &[
            ("svix-id", id),
            ("svix-timestamp", &timestamp),
            ("svix-signature", &signature),
            ("sec-fetch-site", "cross-site"),
        ],
    )
    .await
    .status
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn bounce(to: &str, kind: &str) -> Value {
    json!({ "type": "email.bounced", "created_at": "2026-11-25T10:00:00Z",
        "data": { "email_id": "e1", "to": [to], "bounce": { "type": kind, "subType": "General", "message": "x" } } })
}

async fn suppressed(app: &TestApp, email: &str) -> bool {
    let mut conn = app.state.db.acquire().await.unwrap();
    is_suppressed(app.state.vault().unwrap(), &mut conn, email).await.unwrap()
}

#[sqlx::test(migrations = false)]
async fn permanent_bounces_and_complaints_suppress_recipients(db: PgPool) {
    let app = app(db).await;
    assert_eq!(
        deliver(&app, "msg_1", &bounce("Ada@Example.com", "Permanent"), now()).await,
        StatusCode::NO_CONTENT
    );
    assert!(suppressed(&app, "ada@example.com").await);
    assert_eq!(
        deliver(&app, "msg_1", &bounce("Ada@Example.com", "Permanent"), now()).await,
        StatusCode::NO_CONTENT
    );

    deliver(&app, "msg_2", &bounce("bob@example.com", "Temporary"), now()).await;
    assert!(!suppressed(&app, "bob@example.com").await);

    let complaint = json!({ "type": "email.complained", "created_at": "2026-11-25T10:00:00Z",
        "data": { "email_id": "e2", "to": ["eve@example.com"] } });
    deliver(&app, "msg_3", &complaint, now()).await;
    assert!(suppressed(&app, "eve@example.com").await);

    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mail.suppressions").fetch_one(&app.state.db).await.unwrap();
    assert_eq!(rows, 2);
}

#[sqlx::test(migrations = false)]
async fn rejects_forged_or_stale_deliveries(db: PgPool) {
    let app = app(db).await;
    let event = bounce("ada@example.com", "Permanent");
    assert_eq!(deliver(&app, "msg_1", &event, now() - 600).await, StatusCode::UNAUTHORIZED);
    let forged = app
        .send(
            Method::POST,
            "/api/v1/webhooks/resend",
            Some(event),
            None,
            &[("svix-id", "msg_1"), ("svix-timestamp", &now().to_string()), ("svix-signature", "v1,AAAA")],
        )
        .await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
    assert!(!suppressed(&app, "ada@example.com").await);
}

#[sqlx::test(migrations = false)]
async fn webhook_is_disabled_without_secret(db: PgPool) {
    let app = testing::app(db, vec![Box::new(Mail)], &[]).await;
    let response = app.send(Method::POST, "/api/v1/webhooks/resend", Some(json!({})), None, &[]).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = false)]
async fn production_requires_resend_credentials(db: PgPool) {
    let env = testing::env(&[("APP_ENV", "production")]);
    let mut services = kernel::Services::default();
    let error = kernel::Module::init(&Mail, &env, &mut services).unwrap_err();
    assert!(error.to_string().contains("RESEND_API_KEY_FILE"));
    drop(db);
}
