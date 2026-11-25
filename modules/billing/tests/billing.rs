#![allow(clippy::unwrap_used)]

use axum::http::{Method, StatusCode};
use billing::Billing;
use hmac::{Hmac, KeyInit, Mac};
use identity::Identity;
use kernel::testing::{self, TestApp, TestResponse};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::PgPool;
use tenancy::Tenancy;
use uuid::Uuid;

const PASSWORD: &str = "quiet violet harbor lamp";
const SECRET: &str = "pdl_ntfset_test_secret";
const PLANS: &str = r#"
[free]
limits = { projects = 1 }

[plans.pro]
name = "Pro"
prices = ["pri_pro"]
features = ["exports"]
limits = { projects = 100 }
"#;
const ENV: &[(&str, &str)] = &[
    ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
    ("IDENTITY_ARGON2_ITERATIONS", "1"),
    ("IDENTITY_BREACH_CHECK", "false"),
    ("IDENTITY_SESSION_CACHE_SECS", "0"),
    ("TENANCY_CACHE_SECS", "0"),
    ("BILLING_CACHE_SECS", "0"),
    ("BILLING_PLANS", PLANS),
    ("PADDLE_WEBHOOK_SECRET", SECRET),
];

async fn app(db: PgPool) -> TestApp {
    testing::app(db, vec![Box::new(Identity), Box::new(Tenancy), Box::new(Billing)], ENV).await
}

fn link_token(app: &TestApp, to: &str) -> String {
    let text = app.outbox.last_to(to).unwrap().text;
    let start = text.find("#token=").unwrap() + 7;
    text[start..].split_whitespace().next().unwrap().to_owned()
}

async fn register(app: &TestApp, email: &str) -> String {
    let signup = json!({ "email": email, "password": PASSWORD });
    let binding =
        app.request(Method::POST, "/api/v1/auth/signup", Some(signup), None).await.cookie("__Host-signup");
    app.run_jobs().await;
    let token = json!({ "token": link_token(app, email) });
    app.send(
        Method::POST,
        "/api/v1/auth/verify-email",
        Some(token),
        binding.map(|value| format!("__Host-signup={value}")),
        &[],
    )
    .await
    .cookie("__Host-session")
    .unwrap()
}

async fn org(app: &TestApp, session: &str) -> String {
    let created =
        app.request(Method::POST, "/api/v1/orgs", Some(json!({ "name": "Acme" })), Some(session)).await;
    app.run_jobs().await;
    created.body["id"].as_str().unwrap().to_owned()
}

async fn overview(app: &TestApp, org: &str, session: &str) -> TestResponse {
    app.request(Method::GET, &format!("/api/v1/orgs/{org}/billing"), None, Some(session)).await
}

fn subscription_event(app: &TestApp, event_id: &str, org: &str, status: &str, occurred_at: &str) -> Value {
    let token = Uuid::parse_str(org).ok().map(|id| billing::checkout_token(&app.state, id).unwrap());
    json!({
        "event_id": event_id,
        "event_type": "subscription.updated",
        "occurred_at": occurred_at,
        "notification_id": "ntf_1",
        "data": {
            "id": "sub_01", "status": status, "customer_id": "ctm_01",
            "custom_data": { "org_id": org, "checkout_token": token },
            "items": [{ "status": "active", "quantity": 1, "price": { "id": "pri_pro", "product_id": "pro_1" } }],
            "current_billing_period": { "starts_at": "2026-11-01T00:00:00Z", "ends_at": "2026-12-01T00:00:00Z" },
            "scheduled_change": null,
            "updated_at": occurred_at
        }
    })
}

async fn deliver(app: &TestApp, event: &Value, secret: &str, timestamp: i64) -> StatusCode {
    let body = event.to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{timestamp}:{body}").as_bytes());
    let header = format!("ts={timestamp};h1={}", hex::encode(mac.finalize().into_bytes()));
    let status = app
        .send(
            Method::POST,
            "/api/v1/webhooks/paddle",
            Some(event.clone()),
            None,
            &[("paddle-signature", &header)],
        )
        .await
        .status;
    app.run_jobs().await;
    status
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[sqlx::test(migrations = false)]
async fn subscriptions_drive_entitlements(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let org = org(&app, &session).await;

    let free = overview(&app, &org, &session).await;
    assert_eq!(free.status, StatusCode::OK);
    assert_eq!(free.body["entitlements"]["plans"], json!(["free"]));
    assert_eq!(free.body["checkout"]["custom_data"]["org_id"], org);
    assert!(free.body["checkout"]["customer_id"].is_null());

    let active = subscription_event(&app, "evt_1", &org, "active", "2026-11-25T10:00:00Z");
    assert_eq!(deliver(&app, &active, SECRET, now()).await, StatusCode::OK);
    let pro = overview(&app, &org, &session).await;
    assert_eq!(pro.body["entitlements"]["plans"], json!(["pro"]));
    assert_eq!(pro.body["entitlements"]["limits"]["projects"], 100);
    assert_eq!(pro.body["subscriptions"][0]["status"], "active");
    assert_eq!(pro.body["checkout"]["customer_id"], "ctm_01");

    let entitlements = billing::entitlements(&app.state, Uuid::parse_str(&org).unwrap()).await.unwrap();
    assert!(entitlements.require("exports").is_ok());
    assert!(entitlements.require("sso").is_err());

    let stale = subscription_event(&app, "evt_0", &org, "canceled", "2026-11-25T09:00:00Z");
    deliver(&app, &stale, SECRET, now()).await;
    assert_eq!(overview(&app, &org, &session).await.body["subscriptions"][0]["status"], "active");

    let canceled = subscription_event(&app, "evt_2", &org, "canceled", "2026-11-25T11:00:00Z");
    deliver(&app, &canceled, SECRET, now()).await;
    assert_eq!(overview(&app, &org, &session).await.body["entitlements"]["plans"], json!(["free"]));
}

#[sqlx::test(migrations = false)]
async fn webhooks_are_authenticated_and_idempotent(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    let org = org(&app, &session).await;
    let event = subscription_event(&app, "evt_1", &org, "active", "2026-11-25T10:00:00Z");

    assert_eq!(deliver(&app, &event, "pdl_ntfset_wrong", now()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(deliver(&app, &event, SECRET, now() - 120).await, StatusCode::UNAUTHORIZED);
    assert_eq!(overview(&app, &org, &session).await.body["entitlements"]["plans"], json!(["free"]));

    assert_eq!(deliver(&app, &event, SECRET, now()).await, StatusCode::OK);
    assert_eq!(deliver(&app, &event, SECRET, now()).await, StatusCode::OK);
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM kernel.jobs WHERE name = 'billing.apply_event'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(jobs, 1);
}

#[sqlx::test(migrations = false)]
async fn subscriptions_cannot_move_between_organizations(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let bob = register(&app, "bob@example.com").await;
    let acme = org(&app, &ada).await;
    let globex = org(&app, &bob).await;
    deliver(&app, &subscription_event(&app, "evt_1", &acme, "active", "2026-11-25T10:00:00Z"), SECRET, now())
        .await;
    deliver(
        &app,
        &subscription_event(&app, "evt_2", &globex, "active", "2026-11-25T11:00:00Z"),
        SECRET,
        now(),
    )
    .await;
    assert_eq!(overview(&app, &acme, &ada).await.body["entitlements"]["plans"], json!(["pro"]));
    assert_eq!(overview(&app, &globex, &bob).await.body["entitlements"]["plans"], json!(["free"]));
}

#[sqlx::test(migrations = false)]
async fn events_without_organization_are_ignored(db: PgPool) {
    let app = app(db.clone()).await;
    let mut event = subscription_event(&app, "evt_1", "not-a-uuid", "active", "2026-11-25T10:00:00Z");
    event["data"]["custom_data"] = Value::Null;
    assert_eq!(deliver(&app, &event, SECRET, now()).await, StatusCode::OK);
    let session = register(&app, "ada@example.com").await;
    let org = org(&app, &session).await;
    let mut forged = subscription_event(&app, "evt_2", &org, "active", "2026-11-25T10:00:00Z");
    forged["data"]["custom_data"]["checkout_token"] = json!("00");
    assert_eq!(deliver(&app, &forged, SECRET, now()).await, StatusCode::OK);
    let removed = Uuid::now_v7().to_string();
    let orphan = subscription_event(&app, "evt_3", &removed, "active", "2026-11-25T10:00:00Z");
    assert_eq!(deliver(&app, &orphan, SECRET, now()).await, StatusCode::OK);
    app.run_jobs().await;
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM billing.subscriptions").fetch_one(&db).await.unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrations = false)]
async fn billing_access_follows_roles(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let acme = org(&app, &ada).await;
    let roles = app.request(Method::GET, &format!("/api/v1/orgs/{acme}/roles"), None, Some(&ada)).await;
    let member_role =
        roles.body.as_array().unwrap().iter().find(|role| role["builtin"] == "member").unwrap()["id"].clone();
    let invite = json!({ "email": "bob@example.com", "role_id": member_role });
    app.request(Method::POST, &format!("/api/v1/orgs/{acme}/invitations"), Some(invite), Some(&ada)).await;
    app.run_jobs().await;
    let token = link_token(&app, "bob@example.com");
    let bob = register(&app, "bob@example.com").await;
    app.request(Method::POST, "/api/v1/invitations/accept", Some(json!({ "token": token })), Some(&bob))
        .await;

    assert_eq!(overview(&app, &acme, &bob).await.status, StatusCode::OK);
    let portal =
        app.request(Method::POST, &format!("/api/v1/orgs/{acme}/billing/portal"), None, Some(&bob)).await;
    assert_eq!(portal.status, StatusCode::FORBIDDEN);
    let unconfigured =
        app.request(Method::POST, &format!("/api/v1/orgs/{acme}/billing/portal"), None, Some(&ada)).await;
    assert_eq!(unconfigured.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[sqlx::test(migrations = false)]
async fn deleting_an_organization_removes_its_billing(db: PgPool) {
    let app = app(db.clone()).await;
    let ada = register(&app, "ada@example.com").await;
    let acme = org(&app, &ada).await;
    deliver(&app, &subscription_event(&app, "evt_1", &acme, "active", "2026-11-25T10:00:00Z"), SECRET, now())
        .await;
    let deleted = app.request(Method::DELETE, &format!("/api/v1/orgs/{acme}"), None, Some(&ada)).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    app.run_jobs().await;
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM billing.subscriptions").fetch_one(&db).await.unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrations = false)]
async fn publishes_the_plan_catalog(db: PgPool) {
    let app = app(db).await;
    let plans = app.request(Method::GET, "/api/v1/billing/plans", None, None).await;
    assert_eq!(plans.status, StatusCode::OK);
    assert_eq!(plans.body["plans"]["pro"]["prices"], json!(["pri_pro"]));
    assert_eq!(plans.body["free"]["limits"]["projects"], 1);
}
