#![allow(clippy::unwrap_used)]

use axum::http::{Method, StatusCode};
use identity::Identity;
use kernel::{
    db,
    testing::{self, TestApp, TestResponse},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tenancy::Tenancy;
use uuid::Uuid;

const PASSWORD: &str = "quiet violet harbor lamp";
const ENV: &[(&str, &str)] = &[
    ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
    ("IDENTITY_ARGON2_ITERATIONS", "1"),
    ("IDENTITY_BREACH_CHECK", "false"),
    ("IDENTITY_SESSION_CACHE_SECS", "0"),
    ("TENANCY_CACHE_SECS", "0"),
];

async fn app(db: PgPool) -> TestApp {
    testing::app(db, vec![Box::new(Identity), Box::new(Tenancy)], ENV).await
}

async fn call(app: &TestApp, method: Method, path: &str, body: Option<Value>, session: &str) -> TestResponse {
    app.request(method, &format!("/api/v1{path}"), body, Some(session)).await
}

async fn bearer(app: &TestApp, method: Method, path: &str, key: &str) -> TestResponse {
    let auth = format!("Bearer {key}");
    app.send(method, &format!("/api/v1{path}"), None, None, &[("authorization", &auth)]).await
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

async fn create_org(app: &TestApp, session: &str, name: &str) -> String {
    let created = call(app, Method::POST, "/orgs", Some(json!({ "name": name })), session).await;
    assert_eq!(created.status, StatusCode::CREATED);
    app.run_jobs().await;
    created.body["id"].as_str().unwrap().to_owned()
}

async fn role_id(app: &TestApp, session: &str, org: &str, builtin: &str) -> String {
    let roles = call(app, Method::GET, &format!("/orgs/{org}/roles"), None, session).await;
    roles.body.as_array().unwrap().iter().find(|role| role["builtin"] == builtin).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn join(app: &TestApp, owner: &str, org: &str, email: &str, builtin: &str) -> String {
    let role = role_id(app, owner, org, builtin).await;
    let invite = call(
        app,
        Method::POST,
        &format!("/orgs/{org}/invitations"),
        Some(json!({ "email": email, "role_id": role })),
        owner,
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED);
    app.run_jobs().await;
    let token = link_token(app, email);
    let session = register(app, email).await;
    let accepted =
        call(app, Method::POST, "/invitations/accept", Some(json!({ "token": token })), &session).await;
    assert_eq!(accepted.status, StatusCode::OK);
    session
}

#[sqlx::test(migrations = false)]
async fn signup_creates_a_personal_organization(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let orgs = call(&app, Method::GET, "/orgs", None, &session).await;
    assert_eq!(orgs.status, StatusCode::OK);
    assert_eq!(orgs.body.as_array().unwrap().len(), 1);
    assert_eq!(orgs.body[0]["personal"], true);
    assert_eq!(orgs.body[0]["role"], "Owner");
    let org = orgs.body[0]["id"].as_str().unwrap();
    let removed = call(&app, Method::DELETE, &format!("/orgs/{org}"), None, &session).await;
    assert_eq!(removed.status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = false)]
async fn owners_see_every_permission(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let org = create_org(&app, &session, "Acme").await;
    let detail = call(&app, Method::GET, &format!("/orgs/{org}"), None, &session).await;
    assert_eq!(detail.body["owner"], true);
    assert_eq!(detail.body["permissions"].as_array().unwrap().len(), 7);
    assert_eq!(call(&app, Method::GET, "/orgs", None, &session).await.body.as_array().unwrap().len(), 2);
}

#[sqlx::test(migrations = false)]
async fn invitations_grant_scoped_membership(db: PgPool) {
    let app = app(db).await;
    let owner = register(&app, "ada@example.com").await;
    let org = create_org(&app, &owner, "Acme").await;
    let member = join(&app, &owner, &org, "bob@example.com", "member").await;

    let members = call(&app, Method::GET, &format!("/orgs/{org}/members"), None, &member).await;
    assert_eq!(members.status, StatusCode::OK);
    assert_eq!(members.body.as_array().unwrap().len(), 2);

    let role = role_id(&app, &owner, &org, "member").await;
    let invite = json!({ "email": "eve@example.com", "role_id": role });
    let denied = call(&app, Method::POST, &format!("/orgs/{org}/invitations"), Some(invite), &member).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    let rename =
        call(&app, Method::PATCH, &format!("/orgs/{org}"), Some(json!({ "name": "Evil" })), &member).await;
    assert_eq!(rename.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = false)]
async fn invitations_are_bound_to_the_invited_email(db: PgPool) {
    let app = app(db).await;
    let owner = register(&app, "ada@example.com").await;
    let org = create_org(&app, &owner, "Acme").await;
    let role = role_id(&app, &owner, &org, "member").await;
    let invite = json!({ "email": "bob@example.com", "role_id": role });
    call(&app, Method::POST, &format!("/orgs/{org}/invitations"), Some(invite), &owner).await;
    app.run_jobs().await;
    let token = link_token(&app, "bob@example.com");
    let mallory = register(&app, "mallory@example.com").await;
    let stolen =
        call(&app, Method::POST, "/invitations/accept", Some(json!({ "token": token })), &mallory).await;
    assert_eq!(stolen.status, StatusCode::FORBIDDEN);
    let bob = register(&app, "bob@example.com").await;
    let accepted =
        call(&app, Method::POST, "/invitations/accept", Some(json!({ "token": token })), &bob).await;
    assert_eq!(accepted.status, StatusCode::OK);
}

#[sqlx::test(migrations = false)]
async fn organizations_are_isolated(db: PgPool) {
    let app = app(db.clone()).await;
    let ada = register(&app, "ada@example.com").await;
    let bob = register(&app, "bob@example.com").await;
    let acme = create_org(&app, &ada, "Acme").await;
    let globex = create_org(&app, &bob, "Globex").await;

    for path in
        [format!("/orgs/{globex}"), format!("/orgs/{globex}/members"), format!("/orgs/{globex}/roles")]
    {
        assert_eq!(call(&app, Method::GET, &path, None, &ada).await.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        call(&app, Method::GET, &format!("/orgs/{}", Uuid::now_v7()), None, &ada).await.status,
        StatusCode::NOT_FOUND
    );

    let app_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move { sqlx::Executor::execute(conn, "SET ROLE app").await.map(|_| ()) })
        })
        .connect_with(db.connect_options().as_ref().clone())
        .await
        .unwrap();
    let mut tx = db::tenant_tx(&app_role, Uuid::parse_str(&acme).unwrap()).await.unwrap();
    let orgs: Vec<String> =
        sqlx::query_scalar("SELECT name FROM tenancy.organizations").fetch_all(&mut *tx).await.unwrap();
    assert_eq!(orgs, ["Acme"]);
    let roles: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenancy.roles").fetch_one(&mut *tx).await.unwrap();
    assert_eq!(roles, 4);
    let escape = sqlx::query("UPDATE tenancy.organizations SET name = 'pwned' WHERE id = $1")
        .bind(Uuid::parse_str(&globex).unwrap())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(escape.rows_affected(), 0);
}

#[sqlx::test(migrations = false)]
async fn keeps_at_least_one_owner(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let org = create_org(&app, &ada, "Acme").await;
    let me = call(&app, Method::GET, "/me", None, &ada).await.body["id"].as_str().unwrap().to_owned();
    let admin_role = role_id(&app, &ada, &org, "admin").await;
    let demote = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{org}/members/{me}"),
        Some(json!({ "role_id": admin_role })),
        &ada,
    )
    .await;
    assert_eq!(demote.status, StatusCode::CONFLICT);
    let leave = call(&app, Method::DELETE, &format!("/orgs/{org}/members/{me}"), None, &ada).await;
    assert_eq!(leave.status, StatusCode::CONFLICT);

    let bob = join(&app, &ada, &org, "bob@example.com", "admin").await;
    let bob_id = call(&app, Method::GET, "/me", None, &bob).await.body["id"].as_str().unwrap().to_owned();
    let ada_id = call(&app, Method::GET, "/me", None, &ada).await.body["id"].as_str().unwrap().to_owned();
    let to_self =
        call(&app, Method::POST, &format!("/orgs/{org}/transfer"), Some(json!({ "user_id": ada_id })), &ada)
            .await;
    assert_eq!(to_self.status, StatusCode::BAD_REQUEST);
    let transfer =
        call(&app, Method::POST, &format!("/orgs/{org}/transfer"), Some(json!({ "user_id": bob_id })), &ada)
            .await;
    assert_eq!(transfer.status, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::GET, &format!("/orgs/{org}"), None, &bob).await.body["owner"], true);
    assert_eq!(call(&app, Method::GET, &format!("/orgs/{org}"), None, &ada).await.body["owner"], false);
}

#[sqlx::test(migrations = false)]
async fn roles_cannot_escalate_privileges(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let org = create_org(&app, &ada, "Acme").await;
    let bob = join(&app, &ada, &org, "bob@example.com", "admin").await;
    let role = json!({ "name": "Destroyer", "permissions": ["org.delete"] });
    let escalation = call(&app, Method::POST, &format!("/orgs/{org}/roles"), Some(role.clone()), &bob).await;
    assert_eq!(escalation.status, StatusCode::FORBIDDEN);
    let unknown = json!({ "name": "X", "permissions": ["root"] });
    assert_eq!(
        call(&app, Method::POST, &format!("/orgs/{org}/roles"), Some(unknown), &ada).await.status,
        StatusCode::BAD_REQUEST
    );
    let custom = call(
        &app,
        Method::POST,
        &format!("/orgs/{org}/roles"),
        Some(json!({ "name": "Reader", "permissions": ["members.read"] })),
        &bob,
    )
    .await;
    assert_eq!(custom.status, StatusCode::CREATED);
    let owner_role = role_id(&app, &ada, &org, "owner").await;
    let me = call(&app, Method::GET, "/me", None, &bob).await.body["id"].as_str().unwrap().to_owned();
    let promote = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{org}/members/{me}"),
        Some(json!({ "role_id": owner_role })),
        &bob,
    )
    .await;
    assert_eq!(promote.status, StatusCode::FORBIDDEN);

    let manager = call(
        &app,
        Method::POST,
        &format!("/orgs/{org}/roles"),
        Some(json!({ "name": "Manager", "permissions": ["members.read", "members.manage"] })),
        &ada,
    )
    .await;
    let carol = join(&app, &ada, &org, "carol@example.com", "member").await;
    let carol_id = call(&app, Method::GET, "/me", None, &carol).await.body["id"].as_str().unwrap().to_owned();
    let assigned = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{org}/members/{carol_id}"),
        Some(json!({ "role_id": manager.body["id"] })),
        &ada,
    )
    .await;
    assert_eq!(assigned.status, StatusCode::NO_CONTENT);
    let member_role = role_id(&app, &ada, &org, "member").await;
    let demote = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{org}/members/{me}"),
        Some(json!({ "role_id": member_role })),
        &carol,
    )
    .await;
    assert_eq!(demote.status, StatusCode::FORBIDDEN);
    let removal = call(&app, Method::DELETE, &format!("/orgs/{org}/members/{me}"), None, &carol).await;
    assert_eq!(removal.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = false)]
async fn api_keys_and_role_edits_follow_the_current_authority(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let acme = create_org(&app, &ada, "Acme").await;
    let bob = join(&app, &ada, &acme, "bob@example.com", "admin").await;
    let bob_id = call(&app, Method::GET, "/me", None, &bob).await.body["id"].as_str().unwrap().to_owned();
    let created = call(
        &app,
        Method::POST,
        &format!("/orgs/{acme}/api-keys"),
        Some(json!({ "name": "Bob", "permissions": ["members.read", "members.manage"] })),
        &bob,
    )
    .await;
    let key = created.body["key"].as_str().unwrap().to_owned();
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/members"), &key).await.status,
        StatusCode::OK
    );

    let powerful = call(
        &app,
        Method::POST,
        &format!("/orgs/{acme}/roles"),
        Some(json!({ "name": "Powerful", "permissions": ["members.read", "members.manage", "roles.manage", "api_keys.manage"] })),
        &ada,
    )
    .await;
    let limited = call(
        &app,
        Method::POST,
        &format!("/orgs/{acme}/roles"),
        Some(json!({ "name": "Limited", "permissions": ["members.read", "roles.manage"] })),
        &ada,
    )
    .await;
    let carol = join(&app, &ada, &acme, "carol@example.com", "member").await;
    let carol_id = call(&app, Method::GET, "/me", None, &carol).await.body["id"].as_str().unwrap().to_owned();
    call(
        &app,
        Method::PATCH,
        &format!("/orgs/{acme}/members/{carol_id}"),
        Some(json!({ "role_id": limited.body["id"] })),
        &ada,
    )
    .await;
    let downgrade = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{acme}/roles/{}", powerful.body["id"].as_str().unwrap()),
        Some(json!({ "permissions": ["members.read"] })),
        &carol,
    )
    .await;
    assert_eq!(downgrade.status, StatusCode::FORBIDDEN);

    let admin_role = role_id(&app, &ada, &acme, "admin").await;
    let invite = call(
        &app,
        Method::POST,
        &format!("/orgs/{acme}/invitations"),
        Some(json!({ "email": "dave@example.com", "role_id": admin_role })),
        &bob,
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED);
    app.run_jobs().await;
    let invitation = link_token(&app, "dave@example.com");

    let removed = call(&app, Method::DELETE, &format!("/orgs/{acme}/members/{bob_id}"), None, &ada).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/members"), &key).await.status,
        StatusCode::UNAUTHORIZED
    );
    let dave = register(&app, "dave@example.com").await;
    let accepted =
        call(&app, Method::POST, "/invitations/accept", Some(json!({ "token": invitation })), &dave).await;
    assert_eq!(accepted.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = false)]
async fn api_keys_are_scoped_to_their_organization(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let acme = create_org(&app, &ada, "Acme").await;
    let other = create_org(&app, &ada, "Other").await;
    let created = call(
        &app,
        Method::POST,
        &format!("/orgs/{acme}/api-keys"),
        Some(json!({ "name": "CI", "permissions": ["members.read"], "expires_in_days": 30 })),
        &ada,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let key = created.body["key"].as_str().unwrap().to_owned();
    let id = created.body["id"].as_str().unwrap().to_owned();

    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/members"), &key).await.status,
        StatusCode::OK
    );
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/api-keys"), &key).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{other}/members"), &key).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/members"), "sk_bogus").await.status,
        StatusCode::UNAUTHORIZED
    );

    let listed = call(&app, Method::GET, &format!("/orgs/{acme}/api-keys"), None, &ada).await;
    assert!(listed.body[0]["last_used_at"].is_string());
    assert!(listed.body[0].get("key").is_none());
    assert_eq!(
        call(&app, Method::DELETE, &format!("/orgs/{acme}/api-keys/{id}"), None, &ada).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        bearer(&app, Method::GET, &format!("/orgs/{acme}/members"), &key).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = false)]
async fn organizations_can_require_mfa(db: PgPool) {
    let app = app(db).await;
    let ada = register(&app, "ada@example.com").await;
    let org = create_org(&app, &ada, "Acme").await;
    let update =
        call(&app, Method::PATCH, &format!("/orgs/{org}"), Some(json!({ "require_mfa": true })), &ada).await;
    assert_eq!(update.status, StatusCode::NO_CONTENT);
    let blocked = call(&app, Method::GET, &format!("/orgs/{org}"), None, &ada).await;
    assert_eq!(blocked.status, StatusCode::UNAUTHORIZED);
    assert_eq!(blocked.body["type"], "/problems/mfa-required");
}

#[sqlx::test(migrations = false)]
async fn organizations_can_require_device_bound_passkeys_for_admins(db: PgPool) {
    let app = app(db.clone()).await;
    let ada = register(&app, "ada@example.com").await;
    let org = create_org(&app, &ada, "Acme").await;
    let bob = join(&app, &ada, &org, "bob@example.com", "member").await;
    let update = call(
        &app,
        Method::PATCH,
        &format!("/orgs/{org}"),
        Some(json!({ "require_device_bound_admins": true })),
        &ada,
    )
    .await;
    assert_eq!(update.status, StatusCode::NO_CONTENT);

    let blocked = call(&app, Method::GET, &format!("/orgs/{org}"), None, &ada).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked.body["type"], "/problems/device-bound-required");
    assert_eq!(
        call(&app, Method::GET, &format!("/orgs/{org}/members"), None, &bob).await.status,
        StatusCode::OK
    );

    sqlx::query("UPDATE identity.sessions SET aal = 3").execute(&db).await.unwrap();
    let allowed = call(&app, Method::GET, &format!("/orgs/{org}"), None, &ada).await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.body["require_device_bound_admins"], true);
}

#[sqlx::test(migrations = false)]
async fn organization_routes_accept_native_bearer_sessions(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let credentials = json!({ "email": "ada@example.com", "password": PASSWORD });
    let signed_in = app.native(Method::POST, "/api/v1/auth/login", Some(credentials), None).await;
    let token = signed_in.body["session_token"].as_str().unwrap().to_owned();
    let orgs = app.native(Method::GET, "/api/v1/orgs", None, Some(&token)).await;
    assert_eq!(orgs.status, StatusCode::OK);
    let org = orgs.body[0]["id"].as_str().unwrap();
    let detail = app.native(Method::GET, &format!("/api/v1/orgs/{org}"), None, Some(&token)).await;
    assert_eq!(detail.status, StatusCode::OK);
}
