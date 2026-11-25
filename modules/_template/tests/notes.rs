#![allow(clippy::unwrap_used)]

use axum::http::{Method, StatusCode};
use identity::Identity;
use kernel::testing::{self, TestApp};
use module_template::Notes;
use serde_json::json;
use sqlx::PgPool;
use tenancy::Tenancy;

const ENV: &[(&str, &str)] = &[
    ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
    ("IDENTITY_ARGON2_ITERATIONS", "1"),
    ("IDENTITY_BREACH_CHECK", "false"),
    ("IDENTITY_SESSION_CACHE_SECS", "0"),
    ("TENANCY_CACHE_SECS", "0"),
];

async fn register(app: &TestApp, email: &str) -> String {
    let signup = json!({ "email": email, "password": "quiet violet harbor lamp" });
    let binding =
        app.request(Method::POST, "/api/v1/auth/signup", Some(signup), None).await.cookie("__Host-signup");
    app.run_jobs().await;
    let text = app.outbox.last_to(email).unwrap().text;
    let token = text[text.find("#token=").unwrap() + 7..].split_whitespace().next().unwrap().to_owned();
    let verified = app
        .send(
            Method::POST,
            "/api/v1/auth/verify-email",
            Some(json!({ "token": token })),
            binding.map(|value| format!("__Host-signup={value}")),
            &[],
        )
        .await;
    app.run_jobs().await;
    verified.cookie("__Host-session").unwrap()
}

async fn personal_org(app: &TestApp, session: &str) -> String {
    let orgs = app.request(Method::GET, "/api/v1/orgs", None, Some(session)).await;
    orgs.body[0]["id"].as_str().unwrap().to_owned()
}

#[sqlx::test(migrations = false)]
async fn notes_are_encrypted_and_scoped(db: PgPool) {
    let app =
        testing::app(db.clone(), vec![Box::new(Identity), Box::new(Tenancy), Box::new(Notes)], ENV).await;
    let ada = register(&app, "ada@example.com").await;
    let bob = register(&app, "bob@example.com").await;
    let org = personal_org(&app, &ada).await;
    let path = format!("/api/v1/orgs/{org}/notes");

    let created = app.request(Method::POST, &path, Some(json!({ "body": "launch plan" })), Some(&ada)).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let listed = app.request(Method::GET, &path, None, Some(&ada)).await;
    assert_eq!(listed.body[0]["body"], "launch plan");
    assert_eq!(app.request(Method::GET, &path, None, Some(&bob)).await.status, StatusCode::NOT_FOUND);

    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT body_sealed FROM notes.notes").fetch_one(&db).await.unwrap();
    assert!(!String::from_utf8_lossy(&stored).contains("launch plan"));

    let id = created.body["id"].as_str().unwrap();
    let deleted = app.request(Method::DELETE, &format!("{path}/{id}"), None, Some(&ada)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(app.request(Method::GET, &path, None, Some(&ada)).await.body, json!([]));
}
