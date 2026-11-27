#![allow(clippy::unwrap_used)]

use axum::http::{Method, StatusCode};
use identity::Identity;
use kernel::testing::{self, TestApp, TestResponse};
use serde_json::{Value, json};
use sqlx::PgPool;

const PASSWORD: &str = "quiet violet harbor lamp";
const ENV: &[(&str, &str)] = &[
    ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
    ("IDENTITY_ARGON2_ITERATIONS", "1"),
    ("IDENTITY_BREACH_CHECK", "false"),
    ("IDENTITY_SESSION_CACHE_SECS", "0"),
];

async fn app(db: PgPool) -> TestApp {
    testing::app(db, vec![Box::new(Identity)], ENV).await
}

async fn post(app: &TestApp, path: &str, body: Value, session: Option<&str>) -> TestResponse {
    app.request(Method::POST, &format!("/api/v1{path}"), Some(body), session).await
}

async fn get(app: &TestApp, path: &str, session: Option<&str>) -> TestResponse {
    app.request(Method::GET, &format!("/api/v1{path}"), None, session).await
}

fn link_token(app: &TestApp, to: &str) -> String {
    let text = app.outbox.last_to(&to.to_lowercase()).unwrap().text;
    let start = text.find("#token=").unwrap() + 7;
    text[start..].split_whitespace().next().unwrap().to_owned()
}

async fn register(app: &TestApp, email: &str) -> String {
    let response =
        post(app, "/auth/signup", json!({ "email": email, "password": PASSWORD, "name": "Ada" }), None).await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    let response = verify(app, email, response.cookie("__Host-signup")).await;
    assert_eq!(response.status, StatusCode::OK);
    response.cookie("__Host-session").unwrap()
}

async fn verify(app: &TestApp, email: &str, binding: Option<String>) -> TestResponse {
    let token = json!({ "token": link_token(app, email) });
    let cookie = binding.map(|value| format!("__Host-signup={value}"));
    app.send(Method::POST, "/api/v1/auth/verify-email", Some(token), cookie, &[]).await
}

async fn login(app: &TestApp, email: &str, password: &str) -> TestResponse {
    post(app, "/auth/login", json!({ "email": email, "password": password }), None).await
}

fn totp_code(secret: &str, offset: i64) -> String {
    let totp = totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(secret).unwrap())
        .with_account_name("x")
        .build()
        .unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp() + offset;
    totp.generate(u64::try_from(now).unwrap()).to_string()
}

#[sqlx::test(migrations = false)]
async fn signup_verify_and_profile(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "Ada@Example.com").await;
    let me = get(&app, "/me", Some(&session)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["email"], "ada@example.com");
    assert_eq!(me.body["email_verified"], true);
    assert_eq!(get(&app, "/me", None).await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn signup_does_not_reveal_existing_accounts(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let again =
        post(&app, "/auth/signup", json!({ "email": "ada@example.com", "password": PASSWORD }), None).await;
    assert_eq!(again.status, StatusCode::ACCEPTED);
    assert!(again.cookie("__Host-session").is_none());
    app.run_jobs().await;
    assert_eq!(app.outbox.last_to("ada@example.com").unwrap().subject, "Sign-up attempt");
}

#[sqlx::test(migrations = false)]
async fn verifying_from_another_browser_drops_the_signup_password(db: PgPool) {
    let app = app(db).await;
    post(&app, "/auth/signup", json!({ "email": "ada@example.com", "password": PASSWORD }), None).await;
    app.run_jobs().await;
    let response = verify(&app, "ada@example.com", None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["login_required"], true);
    assert!(response.cookie("__Host-session").is_none());
    assert_eq!(login(&app, "ada@example.com", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn emails_follow_the_user_locale(db: PgPool) {
    let app = app(db).await;
    let signup = json!({ "email": "lucia@example.com", "password": PASSWORD });
    let response = app
        .send(
            Method::POST,
            "/api/v1/auth/signup",
            Some(signup),
            None,
            &[("accept-language", "es-ES,es;q=0.9")],
        )
        .await;
    assert_eq!(response.status, StatusCode::ACCEPTED);
    app.run_jobs().await;
    let message = app.outbox.last_to("lucia@example.com").unwrap();
    assert_eq!(message.subject, "Verifica tu email");
    assert!(message.html.unwrap().contains("lang=\"es\""));
    let session = verify(&app, "lucia@example.com", response.cookie("__Host-signup"))
        .await
        .cookie("__Host-session")
        .unwrap();
    assert_eq!(get(&app, "/me", Some(&session)).await.body["locale"], "es");
    let update =
        app.request(Method::PATCH, "/api/v1/me", Some(json!({ "locale": "fr" })), Some(&session)).await;
    assert_eq!(update.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = false)]
async fn rejects_weak_passwords(db: PgPool) {
    let app = app(db).await;
    let short =
        post(&app, "/auth/signup", json!({ "email": "a@example.com", "password": "short" }), None).await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
    assert_eq!(short.body["type"], "/problems/invalid-request");
}

#[sqlx::test(migrations = false)]
async fn login_requires_valid_credentials_and_verified_email(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    assert_eq!(login(&app, "ada@example.com", "wrong password here!").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, "nobody@example.com", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
    let ok = login(&app, "ada@example.com", PASSWORD).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.body["mfa_required"], false);
    let cookie = ok.headers.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(cookie.starts_with("__Host-session="));
    assert!(cookie.contains("HttpOnly") && cookie.contains("Secure") && cookie.contains("SameSite=Lax"));

    post(&app, "/auth/signup", json!({ "email": "new@example.com", "password": PASSWORD }), None).await;
    assert_eq!(login(&app, "new@example.com", PASSWORD).await.status, StatusCode::CONFLICT);
}

async fn login_from(app: &TestApp, email: &str, password: &str, ip: &str) -> StatusCode {
    let credentials = json!({ "email": email, "password": password });
    app.send(Method::POST, "/api/v1/auth/login", Some(credentials), None, &[("cf-connecting-ip", ip)])
        .await
        .status
}

#[sqlx::test(migrations = false)]
async fn locks_failed_sign_ins_per_network_without_locking_the_owner_out(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    for email in ["ada@example.com", "nobody@example.com"] {
        for _ in 0..10 {
            login_from(&app, email, "wrong password here!", "198.51.100.1").await;
        }
        assert_eq!(login_from(&app, email, PASSWORD, "198.51.100.1").await, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(login_from(&app, "ada@example.com", PASSWORD, "198.51.100.2").await, StatusCode::OK);
    for host in 0..50 {
        login_from(&app, "ada@example.com", "wrong password here!", &format!("192.0.2.{host}")).await;
    }
    assert_eq!(login_from(&app, "ada@example.com", PASSWORD, "198.51.100.3").await, StatusCode::OK);
    app.run_jobs().await;
    let alerts: Vec<_> =
        app.outbox.messages().into_iter().filter(|m| m.subject == "Many failed sign-in attempts").collect();
    assert_eq!(alerts.len(), 1);
}

#[sqlx::test(migrations = false)]
async fn logout_and_device_revocation(db: PgPool) {
    let app = app(db).await;
    let first = register(&app, "ada@example.com").await;
    let second = login(&app, "ada@example.com", PASSWORD).await.cookie("__Host-session").unwrap();
    let devices = get(&app, "/auth/sessions", Some(&first)).await;
    assert_eq!(devices.body.as_array().unwrap().len(), 2);
    assert_eq!(devices.body[0]["ip_prefix"], "203.0.113.0/24");

    let revoked = app.request(Method::DELETE, "/api/v1/auth/sessions", None, Some(&first)).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(get(&app, "/me", Some(&second)).await.status, StatusCode::UNAUTHORIZED);

    assert_eq!(post(&app, "/auth/logout", json!({}), Some(&first)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(get(&app, "/me", Some(&first)).await.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn password_reset_revokes_sessions(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    assert_eq!(
        post(&app, "/auth/password/forgot", json!({ "email": "ghost@example.com" }), None).await.status,
        StatusCode::ACCEPTED
    );
    post(&app, "/auth/password/forgot", json!({ "email": "ada@example.com" }), None).await;
    app.run_jobs().await;
    let token = link_token(&app, "ada@example.com");
    let new_password = "amber window quiet river";
    let reset =
        post(&app, "/auth/password/reset", json!({ "token": token, "password": new_password }), None).await;
    assert_eq!(reset.status, StatusCode::NO_CONTENT);
    let reused =
        post(&app, "/auth/password/reset", json!({ "token": token, "password": new_password }), None).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert_eq!(get(&app, "/me", Some(&session)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, "ada@example.com", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, "ada@example.com", new_password).await.status, StatusCode::OK);
}

#[sqlx::test(migrations = false)]
async fn sensitive_actions_require_recent_authentication(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    sqlx::query("UPDATE identity.sessions SET authenticated_at = now() - interval '11 minutes'")
        .execute(&db)
        .await
        .unwrap();
    let stale = post(&app, "/auth/totp", json!({}), Some(&session)).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.body["type"], "/problems/step-up-required");
    let reauth = post(&app, "/auth/reauthenticate", json!({ "password": PASSWORD }), Some(&session)).await;
    assert_eq!(reauth.status, StatusCode::NO_CONTENT);
    assert_eq!(post(&app, "/auth/totp", json!({}), Some(&session)).await.status, StatusCode::OK);
}

#[sqlx::test(migrations = false)]
async fn totp_enrollment_login_and_recovery(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    let setup = post(&app, "/auth/totp", json!({}), Some(&session)).await;
    let secret = setup.body["secret"].as_str().unwrap().to_owned();
    assert!(setup.body["otpauth_url"].as_str().unwrap().starts_with("otpauth://totp/"));

    let confirmed =
        post(&app, "/auth/totp/confirm", json!({ "code": totp_code(&secret, -30) }), Some(&session)).await;
    assert_eq!(confirmed.status, StatusCode::OK);
    let codes: Vec<String> = confirmed.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);

    let partial = login(&app, "ada@example.com", PASSWORD).await;
    assert_eq!(partial.body["mfa_required"], true);
    let partial = partial.cookie("__Host-session").unwrap();
    let blocked = get(&app, "/me", Some(&partial)).await;
    assert_eq!(blocked.status, StatusCode::UNAUTHORIZED);
    assert_eq!(blocked.body["type"], "/problems/mfa-required");

    let code = totp_code(&secret, 0);
    let verified = post(&app, "/auth/mfa/totp", json!({ "code": code }), Some(&partial)).await;
    assert_eq!(verified.status, StatusCode::OK);
    let full = verified.cookie("__Host-session").unwrap();
    assert_eq!(get(&app, "/me", Some(&full)).await.status, StatusCode::OK);
    assert_eq!(get(&app, "/me", Some(&partial)).await.status, StatusCode::UNAUTHORIZED);

    let another = login(&app, "ada@example.com", PASSWORD).await.cookie("__Host-session").unwrap();
    assert_eq!(
        post(&app, "/auth/mfa/totp", json!({ "code": code }), Some(&another)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let recovered =
        post(&app, "/auth/mfa/recovery", json!({ "code": codes[0].to_lowercase() }), Some(&another)).await;
    assert_eq!(recovered.status, StatusCode::OK);
    assert_eq!(recovered.body["recovery_codes_remaining"], 9);
    let third = login(&app, "ada@example.com", PASSWORD).await.cookie("__Host-session").unwrap();
    assert_eq!(
        post(&app, "/auth/mfa/recovery", json!({ "code": codes[0] }), Some(&third)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = false)]
async fn passkey_ceremonies_start(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let registration = post(&app, "/auth/passkeys/register/start", json!({}), Some(&session)).await;
    assert_eq!(registration.status, StatusCode::OK);
    assert_eq!(registration.body["options"]["publicKey"]["rp"]["id"], "app.example.com");
    let login = post(&app, "/auth/passkeys/login/start", json!({}), None).await;
    assert_eq!(login.status, StatusCode::OK);
    assert!(login.body["ceremony_id"].is_string());
    let bogus = post(
        &app,
        "/auth/passkeys/login/finish",
        json!({ "ceremony_id": login.body["ceremony_id"], "credential": { "id": "AA", "rawId": "AA", "type": "public-key",
            "response": { "authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA", "userHandle": "AA" },
            "extensions": {} } }),
        None,
    )
    .await;
    assert_eq!(bogus.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn rejects_cross_site_cookie_requests(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let response = app
        .send(
            Method::POST,
            "/api/v1/auth/logout",
            None,
            Some(format!("__Host-session={session}")),
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
    assert_eq!(response.status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = false)]
async fn personal_data_is_encrypted_at_rest(db: PgPool) {
    let app = app(db.clone()).await;
    let session = register(&app, "ada@example.com").await;
    post(&app, "/auth/totp", json!({}), Some(&session)).await;
    let dump: String = sqlx::query_scalar(
        "SELECT string_agg(encode(email_index, 'escape') || encode(email_sealed, 'escape') || coalesce(encode(name_sealed, 'escape'), ''), '')
         FROM identity.users",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(!dump.contains("ada@example.com") && !dump.contains("Ada"));
    let secret: Vec<u8> =
        sqlx::query_scalar("SELECT secret FROM identity.totp").fetch_one(&db).await.unwrap();
    assert_eq!(secret[0], 1);
    assert_eq!(get(&app, "/me", Some(&session)).await.body["email"], "ada@example.com");
}

#[sqlx::test(migrations = false)]
async fn alerts_on_sign_in_from_a_new_network(db: PgPool) {
    let app = app(db.clone()).await;
    register(&app, "ada@example.com").await;
    let credentials = json!({ "email": "ada@example.com", "password": PASSWORD });
    app.request(Method::POST, "/api/v1/auth/login", Some(credentials.clone()), None).await;
    app.send(
        Method::POST,
        "/api/v1/auth/login",
        Some(credentials),
        None,
        &[("cf-connecting-ip", "198.51.100.9")],
    )
    .await;
    app.run_jobs().await;
    let alerts: Vec<_> =
        app.outbox.messages().into_iter().filter(|m| m.subject == "New sign-in to your account").collect();
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].text.contains("198.51.100.0/24"));
    let logins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM kernel.audit_log WHERE action = 'identity.login'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(logins, 3);
}

#[sqlx::test(migrations = false)]
async fn magic_links_only_work_in_the_requesting_browser(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let requested = post(&app, "/auth/magic-link", json!({ "email": "ada@example.com" }), None).await;
    assert_eq!(requested.status, StatusCode::ACCEPTED);
    let binding = requested.cookie("__Host-magic").unwrap();
    let unknown = post(&app, "/auth/magic-link", json!({ "email": "ghost@example.com" }), None).await;
    assert_eq!(unknown.status, StatusCode::ACCEPTED);
    assert!(unknown.cookie("__Host-magic").is_some());
    app.run_jobs().await;
    let token = link_token(&app, "ada@example.com");

    let other_browser = post(&app, "/auth/magic-link/verify", json!({ "token": token }), None).await;
    assert_eq!(other_browser.status, StatusCode::UNAUTHORIZED);
    let cookie = Some(format!("__Host-magic={binding}"));
    let verified = app
        .send(
            Method::POST,
            "/api/v1/auth/magic-link/verify",
            Some(json!({ "token": token })),
            cookie.clone(),
            &[],
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    let session = verified.cookie("__Host-session").unwrap();
    assert_eq!(get(&app, "/me", Some(&session)).await.status, StatusCode::OK);
    let reused = app
        .send(Method::POST, "/api/v1/auth/magic-link/verify", Some(json!({ "token": token })), cookie, &[])
        .await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn turnstile_is_required_after_the_soft_limit(db: PgPool) {
    let mut env = ENV.to_vec();
    env.push(("IDENTITY_TURNSTILE_SECRET", "1x0000000000000000000000000000000AA"));
    let app = testing::app(db, vec![Box::new(Identity)], &env).await;
    let attempt = || post(&app, "/auth/password/forgot", json!({ "email": "ada@example.com" }), None);
    for _ in 0..5 {
        assert_eq!(attempt().await.status, StatusCode::ACCEPTED);
    }
    let challenged = attempt().await;
    assert_eq!(challenged.status, StatusCode::FORBIDDEN);
    assert_eq!(challenged.body["type"], "/problems/challenge-required");
}

#[sqlx::test(migrations = false)]
async fn oidc_start_uses_pkce_state_and_nonce(db: PgPool) {
    let mut env = ENV.to_vec();
    env.extend([
        ("IDENTITY_OIDC_PROVIDERS", "google"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_ID", "client-1"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_SECRET", "secret"),
    ]);
    let app = testing::app(db, vec![Box::new(Identity)], &env).await;
    assert_eq!(get(&app, "/auth/providers", None).await.body["providers"], json!(["google"]));
    let started = post(&app, "/auth/oidc/google/start", json!({}), None).await;
    assert_eq!(started.status, StatusCode::OK);
    assert!(started.cookie("__Host-oidc").is_some());
    let url = url::Url::parse(started.body["url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["redirect_uri"], "https://app.example.com/auth/callback/google");
    assert!(params.contains_key("nonce") && params.contains_key("state"));

    let finish = json!({ "code": "abc", "state": params["state"] });
    let without_cookie = post(&app, "/auth/oidc/google/finish", finish.clone(), None).await;
    assert_eq!(without_cookie.status, StatusCode::UNAUTHORIZED);
    let replayed = post(&app, "/auth/oidc/google/finish", finish, None).await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert_eq!(post(&app, "/auth/oidc/github/start", json!({}), None).await.status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = false)]
async fn publishes_the_openapi_document(db: PgPool) {
    let app = app(db).await;
    let document = app.request(Method::GET, "/api/v1/openapi.json", None, None).await;
    assert_eq!(document.status, StatusCode::OK);
    assert_eq!(document.body["openapi"], "3.1.0");
    assert!(document.body["paths"]["/api/v1/auth/login"]["post"].is_object());
    assert!(document.body["components"]["securitySchemes"]["session"].is_object());
}

fn bearer(response: &TestResponse) -> String {
    response.body["session_token"].as_str().unwrap().to_owned()
}

#[sqlx::test(migrations = false)]
async fn native_clients_get_a_bearer_session_instead_of_a_cookie(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let credentials = json!({ "email": "ada@example.com", "password": PASSWORD });

    let signed_in = app.native(Method::POST, "/api/v1/auth/login", Some(credentials.clone()), None).await;
    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.body["mfa_required"], false);
    assert!(signed_in.cookie("__Host-session").is_none());
    let token = bearer(&signed_in);
    assert!(token.starts_with("ss_"));

    let me = app.native(Method::GET, "/api/v1/me", None, Some(&token)).await;
    assert_eq!(me.status, StatusCode::OK);
    let devices = app.native(Method::GET, "/api/v1/auth/sessions", None, Some(&token)).await;
    assert_eq!(devices.body.as_array().unwrap().len(), 2);

    let logout = app.native(Method::POST, "/api/v1/auth/logout", None, Some(&token)).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert_eq!(
        app.native(Method::GET, "/api/v1/me", None, Some(&token)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = false)]
async fn browsers_never_receive_a_readable_session_token(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let credentials = json!({ "email": "ada@example.com", "password": PASSWORD });
    let response = app
        .send(
            Method::POST,
            "/api/v1/auth/login",
            Some(credentials),
            None,
            &[("x-session-transport", "bearer")],
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body.get("session_token").is_none());
    assert!(response.cookie("__Host-session").is_some());
}

#[sqlx::test(migrations = false)]
async fn bearer_sessions_reject_api_keys_and_unknown_tokens(db: PgPool) {
    let app = app(db).await;
    for token in ["sk_live_abc", "ss_unknown", "ss_"] {
        let response = app.native(Method::GET, "/api/v1/me", None, Some(token)).await;
        assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{token}");
    }
}

#[sqlx::test(migrations = false)]
async fn native_second_factor_rotates_the_bearer_token(db: PgPool) {
    let app = app(db).await;
    let session = register(&app, "ada@example.com").await;
    let secret =
        post(&app, "/auth/totp", json!({}), Some(&session)).await.body["secret"].as_str().unwrap().to_owned();
    post(&app, "/auth/totp/confirm", json!({ "code": totp_code(&secret, -30) }), Some(&session)).await;

    let credentials = json!({ "email": "ada@example.com", "password": PASSWORD });
    let partial = app.native(Method::POST, "/api/v1/auth/login", Some(credentials), None).await;
    assert_eq!(partial.body["mfa_required"], true);
    let partial = bearer(&partial);
    let blocked = app.native(Method::GET, "/api/v1/me", None, Some(&partial)).await;
    assert_eq!(blocked.body["type"], "/problems/mfa-required");

    let code = json!({ "code": totp_code(&secret, 0) });
    let verified = app.native(Method::POST, "/api/v1/auth/mfa/totp", Some(code), Some(&partial)).await;
    assert_eq!(verified.status, StatusCode::OK);
    let full = bearer(&verified);
    assert_ne!(full, partial);
    assert_eq!(app.native(Method::GET, "/api/v1/me", None, Some(&full)).await.status, StatusCode::OK);
    assert_eq!(
        app.native(Method::GET, "/api/v1/me", None, Some(&partial)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrations = false)]
async fn native_signup_is_bound_by_a_header_instead_of_a_cookie(db: PgPool) {
    let app = app(db).await;
    let signup = json!({ "email": "ada@example.com", "password": PASSWORD, "name": "Ada" });
    let created = app.native(Method::POST, "/api/v1/auth/signup", Some(signup), None).await;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    assert!(created.cookie("__Host-signup").is_none());
    let binding = created.body["binding"].as_str().unwrap().to_owned();
    app.run_jobs().await;
    let token = json!({ "token": link_token(&app, "ada@example.com") });

    let verified = app
        .native_with(
            Method::POST,
            "/api/v1/auth/verify-email",
            Some(token),
            None,
            &[("x-client-binding", &binding)],
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    let session = bearer(&verified);
    assert_eq!(app.native(Method::GET, "/api/v1/me", None, Some(&session)).await.status, StatusCode::OK);
}

#[sqlx::test(migrations = false)]
async fn native_email_confirmed_elsewhere_requires_signing_in(db: PgPool) {
    let app = app(db).await;
    let signup = json!({ "email": "ada@example.com", "password": PASSWORD, "name": "Ada" });
    app.native(Method::POST, "/api/v1/auth/signup", Some(signup), None).await;
    app.run_jobs().await;
    let token = json!({ "token": link_token(&app, "ada@example.com") });
    let verified = app.native(Method::POST, "/api/v1/auth/verify-email", Some(token), None).await;
    assert_eq!(verified.status, StatusCode::OK);
    assert_eq!(verified.body["login_required"], true);
    assert!(verified.body.get("session_token").is_none());
}

#[sqlx::test(migrations = false)]
async fn native_magic_link_is_bound_to_the_requesting_app(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let requested = app
        .native(Method::POST, "/api/v1/auth/magic-link", Some(json!({ "email": "ada@example.com" })), None)
        .await;
    assert_eq!(requested.status, StatusCode::ACCEPTED);
    let binding = requested.body["binding"].as_str().unwrap().to_owned();
    app.run_jobs().await;
    let token = link_token(&app, "ada@example.com");

    let stranger = app
        .native_with(
            Method::POST,
            "/api/v1/auth/magic-link/verify",
            Some(json!({ "token": token })),
            None,
            &[("x-client-binding", "not-the-binding")],
        )
        .await;
    assert_eq!(stranger.status, StatusCode::UNAUTHORIZED);

    let verified = app
        .native_with(
            Method::POST,
            "/api/v1/auth/magic-link/verify",
            Some(json!({ "token": token })),
            None,
            &[("x-client-binding", &binding)],
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    assert!(bearer(&verified).starts_with("ss_"));
}

#[sqlx::test(migrations = false)]
async fn browsers_keep_the_binding_in_a_cookie(db: PgPool) {
    let app = app(db).await;
    register(&app, "ada@example.com").await;
    let requested = post(&app, "/auth/magic-link", json!({ "email": "ada@example.com" }), None).await;
    assert!(requested.cookie("__Host-magic").is_some());
    assert!(requested.body.get("binding").is_none());
}

#[sqlx::test(migrations = false)]
async fn native_oidc_start_returns_the_binding_and_the_same_redirect(db: PgPool) {
    let mut env = ENV.to_vec();
    env.extend([
        ("IDENTITY_OIDC_PROVIDERS", "google"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_ID", "client-1"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_SECRET", "secret"),
    ]);
    let app = testing::app(db, vec![Box::new(Identity)], &env).await;
    let started = app.native(Method::POST, "/api/v1/auth/oidc/google/start", Some(json!({})), None).await;
    assert_eq!(started.status, StatusCode::OK);
    assert!(started.cookie("__Host-oidc").is_none());
    assert_eq!(started.body["binding"].as_str().unwrap().len(), 43);
    let url = url::Url::parse(started.body["url"].as_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["redirect_uri"], "https://app.example.com/auth/callback/google");

    let finish = json!({ "code": "abc", "state": params["state"] });
    let unbound = app
        .native_with(
            Method::POST,
            "/api/v1/auth/oidc/google/finish",
            Some(finish),
            None,
            &[("x-client-binding", "wrong")],
        )
        .await;
    assert_eq!(unbound.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = false)]
async fn android_passkey_origins_are_configurable(db: PgPool) {
    let mut env = ENV.to_vec();
    env.push(("IDENTITY_ANDROID_APK_KEY_HASHES", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    let app = testing::app(db, vec![Box::new(Identity)], &env).await;
    assert_eq!(get(&app, "/auth/providers", None).await.status, StatusCode::OK);
}

async fn attested_app(db: PgPool) -> TestApp {
    let mut env = ENV.to_vec();
    env.push(("IDENTITY_APPLE_APP_IDS", "ABCDE12345.com.example.app"));
    testing::app(db, vec![Box::new(Identity)], &env).await
}

#[sqlx::test(migrations = false)]
async fn device_challenges_exist_only_when_attestation_is_configured(db: PgPool) {
    let plain = app(db.clone()).await;
    assert_eq!(post(&plain, "/auth/device-challenge", json!({}), None).await.status, StatusCode::NOT_FOUND);
    let app = attested_app(db).await;
    let issued = post(&app, "/auth/device-challenge", json!({}), None).await;
    assert_eq!(issued.status, StatusCode::OK);
    assert_eq!(issued.body["challenge"].as_str().unwrap().len(), 43);
}

#[sqlx::test(migrations = false)]
async fn attestation_answers_the_challenge_and_each_challenge_works_once(db: PgPool) {
    let app = attested_app(db).await;
    let forgot = |header: Option<String>| {
        let headers: Vec<(&str, String)> =
            header.into_iter().map(|value| ("x-device-attestation", value)).collect();
        let app = &app;
        async move {
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(name, value)| (*name, value.as_str())).collect();
            app.send(
                Method::POST,
                "/api/v1/auth/password/forgot",
                Some(json!({ "email": "ada@example.com" })),
                None,
                &headers,
            )
            .await
        }
    };
    for _ in 0..5 {
        assert_eq!(forgot(None).await.status, StatusCode::ACCEPTED);
    }
    assert_eq!(forgot(None).await.body["type"], "/problems/challenge-required");
    let challenge = post(&app, "/auth/device-challenge", json!({}), None).await.body["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let forged = forgot(Some(format!("apple {challenge} bm90IGFuIGF0dGVzdGF0aW9u"))).await;
    assert_eq!(forged.body["type"], "/problems/challenge-required");
    let unknown = forgot(Some("apple unknown-challenge bm90".to_owned())).await;
    assert_eq!(unknown.body["type"], "/problems/challenge-required");
    let malformed = forgot(Some("apple".to_owned())).await;
    assert_eq!(malformed.body["type"], "/problems/challenge-required");
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.device_challenges")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(remaining, 0);
}

fn apple_env() -> Vec<(&'static str, &'static str)> {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    let document =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        STANDARD.encode(document.as_ref())
    );
    let mut env = ENV.to_vec();
    env.extend([
        ("IDENTITY_OIDC_PROVIDERS", "apple"),
        ("IDENTITY_OIDC_APPLE_CLIENT_ID", "com.example.web"),
        ("IDENTITY_OIDC_APPLE_NATIVE_CLIENT_ID", "com.example.app"),
        ("IDENTITY_OIDC_APPLE_TEAM_ID", "TEAM123456"),
        ("IDENTITY_OIDC_APPLE_KEY_ID", "KEY1234567"),
        ("IDENTITY_OIDC_APPLE_KEY", Box::leak(pem.into_boxed_str())),
    ]);
    env
}

#[sqlx::test(migrations = false)]
async fn apple_sign_in_posts_the_answer_back_and_keeps_the_name_once(db: PgPool) {
    use tower::ServiceExt;

    let app = testing::app(db.clone(), vec![Box::new(Identity)], &apple_env()).await;
    assert_eq!(get(&app, "/auth/providers", None).await.body["providers"], json!(["apple"]));
    let started = post(&app, "/auth/oidc/apple/start", json!({}), None).await;
    assert_eq!(started.status, StatusCode::OK);
    let url = url::Url::parse(started.body["url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some("appleid.apple.com"));
    let params: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["response_mode"], "form_post");
    assert_eq!(params["scope"], "openid email name");
    assert_eq!(params["client_id"], "com.example.web");
    assert_eq!(params["redirect_uri"], "https://app.example.com/api/v1/auth/oidc/apple/callback");
    assert!(!params.contains_key("code_challenge"));
    let user = url::form_urlencoded::byte_serialize(br#"{"name":{"firstName":"Ada","lastName":"Lovelace"}}"#)
        .collect::<String>();
    let form = format!("code=c-1&state={}&user={user}", params["state"]);
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/oidc/apple/callback")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("sec-fetch-site", "cross-site")
        .header("origin", "https://appleid.apple.com")
        .header("cookie", "__cf_bm=edge")
        .body(axum::body::Body::from(form))
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response.headers()["location"].to_str().unwrap();
    assert_eq!(
        location,
        format!("https://app.example.com/auth/callback/apple?code=c-1&state={}", params["state"])
    );
    let name: Option<String> =
        sqlx::query_scalar("SELECT state->>'name' FROM identity.ceremonies WHERE kind = 'oidc'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(name.as_deref(), Some("Ada Lovelace"));
}

#[sqlx::test(migrations = false)]
async fn only_form_post_providers_take_the_callback(db: PgPool) {
    let mut env = ENV.to_vec();
    env.extend([
        ("IDENTITY_OIDC_PROVIDERS", "google"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_ID", "client-1"),
        ("IDENTITY_OIDC_GOOGLE_CLIENT_SECRET", "secret"),
    ]);
    let app = testing::app(db, vec![Box::new(Identity)], &env).await;
    let refused = app.send(Method::POST, "/api/v1/auth/oidc/google/callback", None, None, &[]).await;
    assert_ne!(refused.status, StatusCode::SEE_OTHER);
}
