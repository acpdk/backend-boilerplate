#![allow(clippy::unwrap_used)]

use audit::Audit;
use axum::http::{Method, StatusCode};
use billing::Billing;
use identity::Identity;
use kernel::testing::{self, TestApp, TestResponse};
use privacy::Privacy;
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
];

async fn app(db: PgPool, grace_days: &'static str) -> TestApp {
    let mut env = BASE.to_vec();
    env.push(("PRIVACY_ERASURE_GRACE_DAYS", grace_days));
    let modules: Vec<Box<dyn kernel::Module>> =
        vec![Box::new(Identity), Box::new(Tenancy), Box::new(Billing), Box::new(Privacy), Box::new(Audit)];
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

fn consent<'a>(states: &'a Value, purpose: &str) -> &'a Value {
    states.as_array().unwrap().iter().find(|state| state["purpose"] == purpose).unwrap()
}

#[sqlx::test(migrations = false)]
async fn consents_record_choices_and_honour_gpc(db: PgPool) {
    let app = app(db, "14").await;
    let session = register(&app, "ada@example.com").await;
    let initial = call(&app, Method::GET, "/privacy/consents", None, &session).await;
    assert_eq!(consent(&initial.body, "marketing_email")["granted"], false);

    let grant = |purpose: &str| json!({ "purpose": purpose, "granted": true, "policy_version": "2026-11" });
    let granted =
        call(&app, Method::PUT, "/privacy/consents", Some(grant("personalized_ads")), &session).await;
    assert_eq!(consent(&granted.body, "personalized_ads")["granted"], true);

    let cookie = Some(format!("__Host-session={session}"));
    let with_gpc =
        app.send(Method::GET, "/api/v1/privacy/consents", None, cookie.clone(), &[("sec-gpc", "1")]).await;
    assert_eq!(consent(&with_gpc.body, "personalized_ads")["granted"], false);
    assert_eq!(consent(&with_gpc.body, "personalized_ads")["source"], "gpc");

    let blocked = app
        .send(
            Method::PUT,
            "/api/v1/privacy/consents",
            Some(grant("personalized_ads")),
            cookie.clone(),
            &[("sec-gpc", "1")],
        )
        .await;
    assert_eq!(consent(&blocked.body, "personalized_ads")["granted"], false);
    let allowed = app
        .send(
            Method::PUT,
            "/api/v1/privacy/consents",
            Some(grant("marketing_email")),
            cookie,
            &[("sec-gpc", "1")],
        )
        .await;
    assert_eq!(consent(&allowed.body, "marketing_email")["granted"], true);

    let unknown = call(&app, Method::PUT, "/privacy/consents", Some(grant("telepathy")), &session).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = false)]
async fn users_can_export_their_data(db: PgPool) {
    let app = app(db, "14").await;
    let session = register(&app, "ada@example.com").await;
    let requested = call(&app, Method::POST, "/privacy/exports", None, &session).await;
    assert_eq!(requested.status, StatusCode::ACCEPTED);
    assert_eq!(
        call(&app, Method::POST, "/privacy/exports", None, &session).await.status,
        StatusCode::CONFLICT
    );
    app.run_jobs().await;

    let exports = call(&app, Method::GET, "/privacy/exports", None, &session).await;
    assert_eq!(exports.body[0]["status"], "ready");
    assert_eq!(app.outbox.last_to("ada@example.com").unwrap().subject, "Your data export is ready");

    let id = requested.body["id"].as_str().unwrap();
    let download = app
        .send(
            Method::GET,
            &format!("/api/v1/privacy/exports/{id}"),
            None,
            Some(format!("__Host-session={session}")),
            &[],
        )
        .await;
    assert_eq!(download.status, StatusCode::OK);
    assert!(download.headers["content-disposition"].to_str().unwrap().contains("attachment"));
    let data = &download.body["data"];
    assert_eq!(data["identity"]["email"], "ada@example.com");
    assert_eq!(data["tenancy"]["memberships"][0]["organization"], "Personal");
    assert!(data["audit"].as_array().unwrap().iter().any(|event| event["action"] == "identity.login"));

    let other = register(&app, "bob@example.com").await;
    assert_eq!(
        call(&app, Method::GET, &format!("/privacy/exports/{id}"), None, &other).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrations = false)]
async fn owners_export_organization_data(db: PgPool) {
    let app = app(db, "14").await;
    let session = register(&app, "ada@example.com").await;
    let org = call(&app, Method::POST, "/orgs", Some(json!({ "name": "Acme" })), &session).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.run_jobs().await;
    let requested = call(&app, Method::POST, &format!("/orgs/{org}/exports"), None, &session).await;
    assert_eq!(requested.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    let id = requested.body["id"].as_str().unwrap();
    let download = call(&app, Method::GET, &format!("/orgs/{org}/exports/{id}"), None, &session).await;
    assert_eq!(download.body["data"]["tenancy"]["name"], "Acme");
    assert_eq!(download.body["data"]["tenancy"]["members"][0]["email"], "ada@example.com");
    assert_eq!(download.body["data"]["billing"]["subscriptions"], json!([]));
}

#[sqlx::test(migrations = false)]
async fn erasure_removes_the_account_and_shreds_keys(db: PgPool) {
    let app = app(db.clone(), "0").await;
    let session = register(&app, "ada@example.com").await;
    let user_id =
        call(&app, Method::GET, "/me", None, &session).await.body["id"].as_str().unwrap().to_owned();
    let scheduled = call(&app, Method::POST, "/privacy/erasure", None, &session).await;
    assert_eq!(scheduled.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    app.run_jobs().await;

    assert_eq!(call(&app, Method::GET, "/me", None, &session).await.status, StatusCode::UNAUTHORIZED);
    let login = json!({ "email": "ada@example.com", "password": PASSWORD });
    assert_eq!(
        app.request(Method::POST, "/api/v1/auth/login", Some(login), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let count = |sql: &'static str| {
        let db = db.clone();
        let user_id = user_id.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .bind(uuid::Uuid::parse_str(&user_id).unwrap())
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    assert_eq!(count("SELECT count(*) FROM identity.users WHERE id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM vault.data_keys WHERE subject_id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM tenancy.organizations WHERE personal_owner = $1").await, 0);
    assert_eq!(
        count("SELECT count(*) FROM privacy.requests WHERE user_id = $1 AND status = 'completed'").await,
        1
    );
    assert_eq!(app.outbox.last_to("ada@example.com").unwrap().subject, "Your account was deleted");
}

#[sqlx::test(migrations = false)]
async fn erasure_requires_handing_over_shared_organizations(db: PgPool) {
    let app = app(db, "14").await;
    let session = register(&app, "ada@example.com").await;
    call(&app, Method::POST, "/orgs", Some(json!({ "name": "Acme" })), &session).await;
    let blocked = call(&app, Method::POST, "/privacy/erasure", None, &session).await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert!(blocked.body["detail"].as_str().unwrap().contains("Acme"));
}

#[sqlx::test(migrations = false)]
async fn erasure_allows_leaving_organizations_with_another_owner(db: PgPool) {
    let app = app(db, "0").await;
    let ada = register(&app, "ada@example.com").await;
    let bob = register(&app, "bob@example.com").await;
    let org = call(&app, Method::POST, "/orgs", Some(json!({ "name": "Acme" })), &ada).await.body["id"]
        .as_str()
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();
    let bob_id = call(&app, Method::GET, "/me", None, &bob).await.body["id"]
        .as_str()
        .unwrap()
        .parse::<uuid::Uuid>()
        .unwrap();
    let mut tx = kernel::db::tenant_tx(&app.state.db, org).await.unwrap();
    sqlx::query(
        "INSERT INTO tenancy.memberships (org_id, user_id, role_id)
         SELECT $1, $2, id FROM tenancy.roles WHERE org_id = $1 AND builtin = 'owner'",
    )
    .bind(org)
    .bind(bob_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(call(&app, Method::POST, "/privacy/erasure", None, &ada).await.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    app.run_jobs().await;
    assert_eq!(call(&app, Method::GET, "/me", None, &ada).await.status, StatusCode::UNAUTHORIZED);
    let members = call(&app, Method::GET, &format!("/orgs/{org}/members"), None, &bob).await;
    assert_eq!(members.body.as_array().unwrap().len(), 1);
}

#[sqlx::test(migrations = false)]
async fn erasure_can_be_cancelled_during_the_grace_period(db: PgPool) {
    let app = app(db, "14").await;
    let session = register(&app, "ada@example.com").await;
    assert_eq!(
        call(&app, Method::POST, "/privacy/erasure", None, &session).await.status,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        call(&app, Method::POST, "/privacy/erasure", None, &session).await.status,
        StatusCode::CONFLICT
    );
    assert!(call(&app, Method::GET, "/privacy/erasure", None, &session).await.body["due_at"].is_string());
    assert_eq!(
        call(&app, Method::DELETE, "/privacy/erasure", None, &session).await.status,
        StatusCode::NO_CONTENT
    );
    app.run_jobs().await;
    assert_eq!(call(&app, Method::GET, "/me", None, &session).await.status, StatusCode::OK);
    assert_eq!(
        call(&app, Method::GET, "/privacy/erasure", None, &session).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrations = false)]
async fn audit_logs_are_scoped(db: PgPool) {
    let app = app(db, "14").await;
    let ada = register(&app, "ada@example.com").await;
    let log = call(&app, Method::GET, "/me/security-log", None, &ada).await;
    assert!(log.body.as_array().unwrap().iter().any(|event| event["action"] == "identity.login"));
    let org = call(&app, Method::POST, "/orgs", Some(json!({ "name": "Acme" })), &ada).await.body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let org_log = call(&app, Method::GET, &format!("/orgs/{org}/audit-log?limit=5"), None, &ada).await;
    assert_eq!(org_log.body[0]["action"], "tenancy.org_created");
    let bob = register(&app, "bob@example.com").await;
    assert_eq!(
        call(&app, Method::GET, &format!("/orgs/{org}/audit-log"), None, &bob).await.status,
        StatusCode::NOT_FOUND
    );
    let bad = call(&app, Method::GET, "/me/security-log?before=yesterday", None, &ada).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
}
