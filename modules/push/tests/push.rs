#![allow(clippy::unwrap_used)]

use audit::Audit;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use axum::http::{Method, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use billing::Billing;
use identity::Identity;
use kernel::testing::{self, TestApp, TestResponse};
use privacy::Privacy;
use push::Push;
use serde_json::{Value, json};
use sqlx::PgPool;
use tenancy::Tenancy;

const PASSWORD: &str = "quiet violet harbor lamp";
const BASE: &[(&str, &str)] = &[
    ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
    ("IDENTITY_ARGON2_ITERATIONS", "1"),
    ("IDENTITY_BREACH_CHECK", "false"),
    ("IDENTITY_SESSION_CACHE_SECS", "0"),
    ("TENANCY_CACHE_SECS", "0"),
    ("BILLING_CACHE_SECS", "0"),
    ("BILLING_PLANS", "[free]\nlimits = { members = 3 }"),
    ("PUSH_APNS_KEY_ID", "KEY123"),
    ("PUSH_APNS_TEAM_ID", "TEAM123"),
    ("PUSH_APNS_TOPIC", "com.example.app"),
];

fn apns_key() -> &'static str {
    let document =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        STANDARD.encode(document.as_ref())
    );
    Box::leak(pem.into_boxed_str())
}

async fn app(db: PgPool) -> TestApp {
    let mut env = BASE.to_vec();
    env.push(("PUSH_APNS_KEY", apns_key()));
    let modules: Vec<Box<dyn kernel::Module>> = vec![
        Box::new(Identity),
        Box::new(Tenancy),
        Box::new(Billing),
        Box::new(Privacy),
        Box::new(Audit),
        Box::new(Push),
    ];
    testing::app(db, modules, &env).await
}

async fn call(app: &TestApp, method: Method, path: &str, body: Option<Value>, session: &str) -> TestResponse {
    app.request(method, &format!("/api/v1{path}"), body, Some(session)).await
}

fn link_token(app: &TestApp, to: &str) -> String {
    let text = app.outbox.last_to(to).unwrap().text;
    let start = text.find("#token=").unwrap() + 7;
    text[start..].split_whitespace().next().unwrap().to_owned()
}

async fn register(app: &TestApp, email: &str) -> String {
    let signup = json!({ "email": email, "password": PASSWORD, "name": "Ada" });
    let binding =
        app.request(Method::POST, "/api/v1/auth/signup", Some(signup), None).await.cookie("__Host-signup");
    app.run_jobs().await;
    let token = json!({ "token": link_token(app, email) });
    let session = app
        .send(
            Method::POST,
            "/api/v1/auth/verify-email",
            Some(token),
            binding.map(|value| format!("__Host-signup={value}")),
            &[],
        )
        .await
        .cookie("__Host-session")
        .unwrap();
    app.run_jobs().await;
    session
}

async fn devices(db: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM push.devices").fetch_one(db).await.unwrap()
}

fn apns_token(digit: char) -> String {
    digit.to_string().repeat(64)
}

#[sqlx::test(migrations = false)]
async fn registers_one_device_per_session_for_configured_platforms(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    let device = |platform: &str, token: String| json!({ "platform": platform, "token": token });
    let fcm = call(&app, Method::PUT, "/push/device", Some(device("fcm", "token".into())), &session).await;
    assert_eq!(fcm.status, StatusCode::NOT_FOUND);
    let malformed =
        call(&app, Method::PUT, "/push/device", Some(device("apns", "xyz".into())), &session).await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    let first =
        call(&app, Method::PUT, "/push/device", Some(device("apns", apns_token('a'))), &session).await;
    assert_eq!(first.status, StatusCode::NO_CONTENT);
    call(&app, Method::PUT, "/push/device", Some(device("apns", apns_token('b'))), &session).await;
    assert_eq!(devices(&db).await, 1);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token FROM push.devices").fetch_one(&db).await.unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains(&apns_token('b')));
    let anonymous =
        app.request(Method::PUT, "/api/v1/push/device", Some(device("apns", apns_token('c'))), None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn a_token_follows_the_account_that_registered_it_last(db: PgPool) {
    let app = app(db.clone()).await;
    let ada = register(&app, "ada@example.com").await;
    let grace = register(&app, "grace@example.com").await;
    let body = json!({ "platform": "apns", "token": apns_token('a') });
    call(&app, Method::PUT, "/push/device", Some(body.clone()), &ada).await;
    call(&app, Method::PUT, "/push/device", Some(body), &grace).await;
    assert_eq!(devices(&db).await, 1);
}

#[sqlx::test(migrations = false)]
async fn signing_out_or_unregistering_removes_the_device(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    let body = json!({ "platform": "apns", "token": apns_token('a') });
    call(&app, Method::PUT, "/push/device", Some(body.clone()), &session).await;
    assert_eq!(
        call(&app, Method::DELETE, "/push/device", None, &session).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(devices(&db).await, 0);
    call(&app, Method::PUT, "/push/device", Some(body), &session).await;
    assert_eq!(devices(&db).await, 1);
    call(&app, Method::POST, "/auth/logout", None, &session).await;
    assert_eq!(devices(&db).await, 0);
}

#[sqlx::test(migrations = false)]
async fn a_ready_export_is_sent_to_each_device_without_personal_data(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    let body = json!({ "platform": "apns", "token": apns_token('a'), "sandbox": true });
    call(&app, Method::PUT, "/push/device", Some(body), &session).await;
    let requested = call(&app, Method::POST, "/privacy/exports", None, &session).await;
    assert_eq!(requested.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    let request_id = requested.body["id"].as_str().unwrap();
    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM kernel.jobs WHERE name = 'push.send' AND payload <> 'null'::jsonb",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(payload["message"], json!({ "kind": privacy::EXPORT_READY, "id": request_id }));
    assert!(!payload.to_string().contains("ada@example.com"));
    assert!(!payload.to_string().contains(&apns_token('a')));
}
