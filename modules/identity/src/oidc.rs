use axum::{
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kernel::{
    AppError, AppState, ConfigError, Env, Outbound, Secret, StartupError,
    audit::{self, Entry},
    http::{ClientIp, Json},
    token,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::{
    UserRegistered,
    account::{alert, signed_in},
    binding, cookies,
    emails::Email,
    profile,
    service::service,
    session::{self, Authenticated, RecentAuth},
};

const COOKIE: &str = "__Host-oidc";
const CEREMONY_TTL_SECS: f64 = 600.0;

#[derive(Debug)]
pub(crate) struct Provider {
    pub name: String,
    issuers: Vec<String>,
    auth_url: String,
    token_url: String,
    client_id: String,
    client_secret: Secret,
    trusted_email: bool,
    outbound: Outbound,
}

fn leak(value: String) -> &'static str {
    Box::leak(value.into_boxed_str())
}

impl Provider {
    pub fn all_from_env(env: &Env) -> Result<Vec<Self>, StartupError> {
        let names: String = env.or("IDENTITY_OIDC_PROVIDERS", String::new())?;
        names
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| Self::from_env(env, name))
            .collect()
    }

    fn from_env(env: &Env, name: &str) -> Result<Self, StartupError> {
        let key = |suffix: &str| leak(format!("IDENTITY_OIDC_{}_{suffix}", name.to_uppercase()));
        let google = name == "google";
        let default = |value: &str| google.then(|| value.to_owned());
        let issuer: String = env
            .optional(key("ISSUER"))?
            .or(default("https://accounts.google.com"))
            .ok_or(ConfigError::Missing(key("ISSUER")))?;
        let auth_url: String = env
            .optional(key("AUTH_URL"))?
            .or(default("https://accounts.google.com/o/oauth2/v2/auth"))
            .ok_or(ConfigError::Missing(key("AUTH_URL")))?;
        let token_url: String = env
            .optional(key("TOKEN_URL"))?
            .or(default("https://oauth2.googleapis.com/token"))
            .ok_or(ConfigError::Missing(key("TOKEN_URL")))?;
        let token_host = Url::parse(&token_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .ok_or(ConfigError::Invalid(key("TOKEN_URL")))?;
        let mut issuers = vec![issuer.clone()];
        if google {
            issuers.push("accounts.google.com".into());
        }
        Ok(Self {
            name: name.to_owned(),
            issuers,
            auth_url,
            token_url,
            client_id: env.required(key("CLIENT_ID"))?,
            client_secret: env
                .secret(key("CLIENT_SECRET"))?
                .ok_or(ConfigError::Missing(key("CLIENT_SECRET_FILE")))?,
            trusted_email: env.or(key("TRUSTED_EMAIL"), google)?,
            outbound: Outbound::new(&[leak(token_host)])?,
        })
    }
}

pub(crate) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

#[derive(Debug, Deserialize)]
pub(crate) struct Claims {
    iss: String,
    #[serde(deserialize_with = "audience")]
    aud: Vec<String>,
    exp: i64,
    nonce: Option<String>,
    sub: String,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

fn audience<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(value) => vec![value],
        OneOrMany::Many(values) => values,
    })
}

fn decode_segment<T: DeserializeOwned>(jwt: &str, index: usize) -> Option<T> {
    let segment = jwt.split('.').nth(index)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?).ok()
}

#[cfg(fuzzing)]
pub(crate) fn fuzz_claims(id_token: &str) {
    let _ = decode_segment::<Claims>(id_token, 1);
}

pub(crate) fn validate(
    provider: &Provider,
    id_token: &str,
    nonce: &str,
    now: i64,
) -> Result<Claims, AppError> {
    let rejected = || AppError::Unauthenticated;
    let claims: Claims = decode_segment(id_token, 1).ok_or_else(rejected)?;
    let valid = provider.issuers.contains(&claims.iss)
        && claims.aud.contains(&provider.client_id)
        && claims.exp > now
        && claims.nonce.as_deref() == Some(nonce);
    if valid { Ok(claims) } else { Err(rejected()) }
}

#[derive(Serialize, Deserialize)]
struct CeremonyState {
    provider: String,
    verifier: String,
    nonce: String,
    binding: Vec<u8>,
}

#[utoipa::path(get, path = "/auth/providers", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn providers(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let names: Vec<&str> = service(&state)?.providers.iter().map(|provider| provider.name.as_str()).collect();
    Ok(Json(json!({ "providers": names })))
}

#[utoipa::path(post, path = "/auth/oidc/{provider}/start", tag = "identity", params(("provider" = String, Path)), responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn start(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    ip: ClientIp,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    service.guard(&state, &service.login_limit, &ip.bucket(), &headers, ip.0).await?;
    begin(&state, &name, None, &headers).await
}

#[utoipa::path(post, path = "/auth/oidc/{provider}/link", tag = "identity", params(("provider" = String, Path)), responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn link(
    State(state): State<AppState>,
    Path(name): Path<String>,
    RecentAuth(session): RecentAuth,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    begin(&state, &name, Some(session.user_id), &headers).await
}

async fn begin(
    state: &AppState,
    name: &str,
    link_user: Option<Uuid>,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let service = service(state)?;
    let provider = service.provider(name)?;
    let binding = token::random_token();
    let ceremony = CeremonyState {
        provider: provider.name.clone(),
        verifier: token::random_token(),
        nonce: token::random_token(),
        binding: token::hash_token(&binding),
    };
    let id = sqlx::query_scalar!(
        "INSERT INTO identity.ceremonies (user_id, kind, state, expires_at)
         VALUES ($1, 'oidc', $2, now() + make_interval(secs => $3)) RETURNING id",
        link_user,
        serde_json::to_value(&ceremony)?,
        CEREMONY_TTL_SECS
    )
    .fetch_one(&state.db)
    .await?;
    let mut url = Url::parse(&provider.auth_url).map_err(AppError::internal)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair("redirect_uri", &redirect_uri(&service.origin, &provider.name))
        .append_pair("scope", "openid email profile")
        .append_pair("state", &id.to_string())
        .append_pair("nonce", &ceremony.nonce)
        .append_pair("code_challenge", &pkce_challenge(&ceremony.verifier))
        .append_pair("code_challenge_method", "S256");
    Ok(binding::issue(headers, StatusCode::OK, COOKIE, &binding, 600, json!({ "url": url.as_str() })))
}

fn redirect_uri(origin: &str, provider: &str) -> String {
    format!("{origin}/auth/callback/{provider}")
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Finish {
    code: String,
    state: String,
}

#[utoipa::path(post, path = "/auth/oidc/{provider}/finish", tag = "identity", params(("provider" = String, Path)), request_body = Finish, responses((status = 200, description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn finish(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    ip: ClientIp,
    Json(input): Json<Finish>,
) -> Result<Response, AppError> {
    let service = service(&state)?;
    let provider = service.provider(&name)?;
    let invalid = || AppError::Invalid("invalid or expired sign-in attempt".into());
    let id = Uuid::try_parse(&input.state).map_err(|_| invalid())?;
    let row = sqlx::query!(
        "DELETE FROM identity.ceremonies WHERE id = $1 AND kind = 'oidc' AND expires_at > now() RETURNING user_id, state",
        id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(invalid)?;
    let ceremony: CeremonyState = serde_json::from_value(row.state)?;
    let bound =
        binding::read(&headers, COOKIE).is_some_and(|binding| token::hash_token(binding) == ceremony.binding);
    if !bound || ceremony.provider != provider.name {
        return Err(AppError::Unauthenticated);
    }
    let form = [
        ("grant_type", "authorization_code"),
        ("code", input.code.as_str()),
        ("redirect_uri", &redirect_uri(&service.origin, &provider.name)),
        ("client_id", provider.client_id.as_str()),
        ("client_secret", provider.client_secret.expose()),
        ("code_verifier", ceremony.verifier.as_str()),
    ];
    let response = provider
        .outbound
        .request(Method::POST, &provider.token_url)?
        .form(&form)
        .send()
        .await
        .map_err(AppError::internal)?;
    if !response.status().is_success() {
        return Err(AppError::Unauthenticated);
    }
    let tokens: Value = response.json().await.map_err(AppError::internal)?;
    let id_token = tokens["id_token"].as_str().ok_or(AppError::Unauthenticated)?;
    let claims = validate(provider, id_token, &ceremony.nonce, OffsetDateTime::now_utc().unix_timestamp())?;
    let user_id = resolve(&state, provider, &claims, row.user_id).await?;
    if row.user_id.is_some() {
        return Ok((cookies::set(COOKIE, "", 0), Json(json!({ "linked": true }))).into_response());
    }
    let mut tx = state.db.begin().await?;
    let mfa = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM identity.totp WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS "mfa!""#,
        user_id
    )
    .fetch_one(&mut *tx)
    .await?;
    let token = session::create(&mut tx, service, user_id, 1, &session::client(&headers, ip)).await?;
    signed_in(&state, &mut tx, user_id, ip.0, &format!("oidc:{}", provider.name)).await?;
    tx.commit().await?;
    Ok((
        cookies::set(COOKIE, "", 0),
        session::issue(&token, service, &headers, json!({ "mfa_required": mfa })),
    )
        .into_response())
}

pub(crate) async fn resolve(
    state: &AppState,
    provider: &Provider,
    claims: &Claims,
    link_user: Option<Uuid>,
) -> Result<Uuid, AppError> {
    let linked = sqlx::query_scalar!(
        "SELECT user_id FROM identity.oauth_accounts WHERE provider = $1 AND subject = $2",
        provider.name,
        claims.sub
    )
    .fetch_optional(&state.db)
    .await?;
    if let Some(user_id) = linked {
        return match link_user {
            Some(requested) if requested != user_id => {
                Err(AppError::Conflict("this account is linked to another user".into()))
            }
            _ => Ok(user_id),
        };
    }
    let mut tx = state.db.begin().await?;
    let user_id = if let Some(user_id) = link_user {
        user_id
    } else {
        let email = claims
            .email
            .as_deref()
            .filter(|_| claims.email_verified)
            .map(crate::account::normalize_email)
            .transpose()?
            .ok_or(AppError::Unauthenticated)?;
        if !provider.trusted_email {
            return Err(AppError::Conflict(
                "sign in with your email and link this provider from settings".into(),
            ));
        }
        let existing = sqlx::query!(
            r#"SELECT id, email_verified_at IS NOT NULL AS "verified!" FROM identity.users WHERE email_index = $1
               FOR UPDATE"#,
            profile::email_index(state, &email)?
        )
        .fetch_optional(&mut *tx)
        .await?;
        match existing {
            Some(user) if user.verified => user.id,
            Some(user) => {
                sqlx::query!("DELETE FROM identity.passwords WHERE user_id = $1", user.id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query!("UPDATE identity.users SET email_verified_at = now() WHERE id = $1", user.id)
                    .execute(&mut *tx)
                    .await?;
                session::revoke_all(&mut tx, service(state)?, user.id, None).await?;
                crate::account::revoke_tokens(&mut tx, user.id, "verify_email").await?;
                user.id
            }
            None => {
                let user_id = Uuid::now_v7();
                let sealed = profile::seal(state, user_id, &email, "").await?;
                sqlx::query!(
                    "INSERT INTO identity.users (id, email_index, email_sealed, name_sealed, email_verified_at) VALUES ($1, $2, $3, $4, now())",
                    user_id,
                    sealed.index,
                    sealed.email,
                    sealed.name
                )
                .execute(&mut *tx)
                .await?;
                state.jobs.publish(&mut tx, &UserRegistered { user_id }).await?;
                audit::record(
                    &mut tx,
                    Entry {
                        action: "identity.signup",
                        actor: Some(user_id),
                        target: Some(provider.name.clone()),
                        ..Entry::default()
                    },
                )
                .await?;
                user_id
            }
        }
    };
    sqlx::query!(
        "INSERT INTO identity.oauth_accounts (provider, subject, user_id) VALUES ($1, $2, $3)",
        provider.name,
        claims.sub,
        user_id
    )
    .execute(&mut *tx)
    .await?;
    alert(
        state,
        &mut tx,
        user_id,
        "identity.provider_linked",
        &Email::ProviderLinked { provider: provider.name.clone() },
    )
    .await?;
    tx.commit().await?;
    Ok(user_id)
}

#[utoipa::path(get, path = "/auth/oidc", tag = "identity", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn linked(
    State(state): State<AppState>,
    Authenticated(session): Authenticated,
) -> Result<Json<Value>, AppError> {
    let providers = sqlx::query_scalar!(
        "SELECT provider FROM identity.oauth_accounts WHERE user_id = $1",
        session.user_id
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({ "linked": providers })))
}

#[utoipa::path(delete, path = "/auth/oidc/{provider}", tag = "identity", params(("provider" = String, Path)), responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn unlink(
    State(state): State<AppState>,
    RecentAuth(session): RecentAuth,
    Path(name): Path<String>,
) -> Result<StatusCode, AppError> {
    let mut tx = state.db.begin().await?;
    let others = sqlx::query_scalar!(
        r#"SELECT (EXISTS (SELECT 1 FROM identity.passwords WHERE user_id = $1)
              OR EXISTS (SELECT 1 FROM identity.passkeys WHERE user_id = $1)
              OR EXISTS (SELECT 1 FROM identity.oauth_accounts WHERE user_id = $1 AND provider <> $2)) AS "others!""#,
        session.user_id,
        name
    )
    .fetch_one(&mut *tx)
    .await?;
    if !others {
        return Err(AppError::Conflict(
            "add a password or passkey before unlinking your only sign-in method".into(),
        ));
    }
    let removed = sqlx::query!(
        "DELETE FROM identity.oauth_accounts WHERE user_id = $1 AND provider = $2",
        session.user_id,
        name
    )
    .execute(&mut *tx)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    alert(
        &state,
        &mut tx,
        session.user_id,
        "identity.provider_unlinked",
        &Email::ProviderUnlinked { provider: name },
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> Provider {
        Provider {
            name: "google".into(),
            issuers: vec!["https://accounts.google.com".into(), "accounts.google.com".into()],
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            client_id: "client-1".into(),
            client_secret: Secret::new("secret".into()),
            trusted_email: true,
            outbound: Outbound::new(&["oauth2.googleapis.com"]).unwrap(),
        }
    }

    fn jwt(claims: &Value) -> String {
        format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    fn claims(sub: &str, email: &str) -> Claims {
        serde_json::from_value(json!({ "iss": "https://accounts.google.com", "aud": "client-1", "exp": 1,
            "sub": sub, "email": email, "email_verified": true }))
        .unwrap()
    }

    const ENV: &[(&str, &str)] = &[
        ("IDENTITY_ARGON2_MEMORY_KIB", "1024"),
        ("IDENTITY_ARGON2_ITERATIONS", "1"),
        ("IDENTITY_BREACH_CHECK", "false"),
    ];

    #[sqlx::test(migrations = false)]
    async fn resolves_links_and_creates_accounts(db: sqlx::PgPool) {
        let app = kernel::testing::app(db, vec![Box::new(crate::Identity)], ENV).await;
        let state = &app.state;
        let provider = provider();
        let created = resolve(state, &provider, &claims("g-1", "Ada@Example.com"), None).await.unwrap();
        assert_eq!(
            resolve(state, &provider, &claims("g-1", "changed@example.com"), None).await.unwrap(),
            created
        );
        let mut conn = state.db.acquire().await.unwrap();
        let profile = crate::profile::find_user(state, &mut conn, created).await.unwrap().unwrap();
        assert_eq!(profile.email, "ada@example.com");
        assert!(profile.email_verified);
        drop(conn);

        let same_email = resolve(state, &provider, &claims("g-2", "ada@example.com"), None).await.unwrap();
        assert_eq!(same_email, created);

        let untrusted = Provider { name: "corp".into(), trusted_email: false, ..self::provider() };
        assert!(matches!(
            resolve(state, &untrusted, &claims("c-1", "ada@example.com"), None).await,
            Err(AppError::Conflict(_))
        ));
        let linked =
            resolve(state, &untrusted, &claims("c-1", "ada@example.com"), Some(created)).await.unwrap();
        assert_eq!(linked, created);
        assert!(matches!(
            resolve(state, &untrusted, &claims("c-2", "fresh@example.com"), None).await,
            Err(AppError::Conflict(_))
        ));

        let squatter = Uuid::now_v7();
        let sealed = profile::seal(state, squatter, "eve@example.com", "").await.unwrap();
        sqlx::query(
            "INSERT INTO identity.users (id, email_index, email_sealed, name_sealed) VALUES ($1, $2, $3, $4)",
        )
        .bind(squatter)
        .bind(sealed.index)
        .bind(sealed.email)
        .bind(sealed.name)
        .execute(&state.db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO identity.passwords (user_id, hash) VALUES ($1, 'x')")
            .bind(squatter)
            .execute(&state.db)
            .await
            .unwrap();
        assert_eq!(
            resolve(state, &provider, &claims("g-4", "eve@example.com"), None).await.unwrap(),
            squatter
        );
        let password =
            sqlx::query_scalar::<_, String>("SELECT hash FROM identity.passwords WHERE user_id = $1")
                .bind(squatter)
                .fetch_optional(&state.db)
                .await
                .unwrap();
        assert!(password.is_none());

        let mut unverified = claims("g-3", "new@example.com");
        unverified.email_verified = false;
        assert!(matches!(resolve(state, &provider, &unverified, None).await, Err(AppError::Unauthenticated)));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_tokens_are_rejected(token in ".{0,500}", nonce in ".{0,40}") {
            proptest::prop_assert!(validate(&provider(), &token, &nonce, 0).is_err());
        }
    }

    #[test]
    fn computes_rfc7636_challenge() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn validates_id_token_claims() {
        let provider = provider();
        let good = json!({ "iss": "https://accounts.google.com", "aud": "client-1", "exp": 2_000, "nonce": "n",
            "sub": "123", "email": "ada@example.com", "email_verified": true });
        let claims = validate(&provider, &jwt(&good), "n", 1_000).unwrap();
        assert_eq!(claims.sub, "123");
        assert!(claims.email_verified);
        let with = |key: &str, value: Value| {
            let mut claims = good.clone();
            claims[key] = value;
            jwt(&claims)
        };
        assert!(validate(&provider, &with("iss", json!("https://evil.example")), "n", 1_000).is_err());
        assert!(validate(&provider, &with("aud", json!(["other"])), "n", 1_000).is_err());
        assert!(validate(&provider, &with("exp", json!(999)), "n", 1_000).is_err());
        assert!(validate(&provider, &good.to_string(), "n", 1_000).is_err());
        assert!(validate(&provider, &jwt(&good), "other", 1_000).is_err());
        assert!(validate(&provider, &with("aud", json!(["x", "client-1"])), "n", 1_000).is_ok());
    }
}
