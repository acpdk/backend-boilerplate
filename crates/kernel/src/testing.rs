use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::Value;
use sqlx::{Executor, PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use crate::{
    AppError, AppState, Config, Env, JobSpec, Jobs, Kernel, Module, Services, assemble, db, http,
    mail::{MailFuture, Mailer, MailerService, Message},
    run_due_jobs,
};

pub const PUBLIC_ORIGIN: &str = "https://app.example.com";

#[must_use]
pub fn env(overrides: &[(&'static str, &'static str)]) -> Env {
    let overrides = overrides.to_vec();
    Env::new(move |key| {
        overrides.iter().find(|(name, _)| *name == key).map(|(_, value)| (*value).to_owned()).or(match key {
            "APP_ENV" => Some("test".into()),
            "APP_PUBLIC_ORIGIN" => Some(PUBLIC_ORIGIN.into()),
            "APP_DATABASE_URL" => Some("postgres://localhost/test".into()),
            "APP_JOB_CONCURRENCY" => Some("4".into()),
            "APP_MASTER_KEY" => Some("6b".repeat(32)),
            "APP_BLIND_INDEX_KEY" => Some("62".repeat(32)),
            _ => None,
        })
    })
}

#[must_use]
pub fn config() -> Config {
    Config::from_env(&env(&[])).unwrap_or_else(|error| unreachable!("test config is valid: {error}"))
}

pub fn state(db: PgPool, jobs: impl IntoIterator<Item = JobSpec>) -> AppState {
    let jobs = Jobs::new(jobs).unwrap_or_else(|error| unreachable!("test jobs are valid: {error}"));
    AppState { config: Arc::new(config()), db, jobs, services: Arc::new(Services::default()) }
}

#[derive(Debug, Clone, Default)]
pub struct Outbox(Arc<Mutex<Vec<Message>>>);

impl Outbox {
    #[must_use]
    pub fn messages(&self) -> Vec<Message> {
        self.0.lock().map_or_else(|_| Vec::new(), |messages| messages.clone())
    }

    #[must_use]
    pub fn last_to(&self, to: &str) -> Option<Message> {
        self.messages().into_iter().rev().find(|message| message.to == to)
    }
}

impl Mailer for Outbox {
    fn send<'a>(&'a self, _: &'a AppState, message: &'a Message) -> MailFuture<'a> {
        if let Ok(mut messages) = self.0.lock() {
            messages.push(message.clone());
        }
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Clone)]
pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    pub outbox: Outbox,
}

#[derive(Debug)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl TestResponse {
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.headers.get_all(header::SET_COOKIE).iter().find_map(|value| {
            let pair = value.to_str().ok()?.split(';').next()?;
            let (key, value) = pair.split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
    }
}

pub async fn app(
    db: PgPool,
    modules: Vec<Box<dyn Module>>,
    overrides: &[(&'static str, &'static str)],
) -> TestApp {
    let modules: Vec<Box<dyn Module>> =
        std::iter::once(Box::new(Kernel) as Box<dyn Module>).chain(modules).collect();
    let migrator =
        db::migrator(&modules).unwrap_or_else(|error| unreachable!("migrations are valid: {error}"));
    migrator.run(&db).await.unwrap_or_else(|error| unreachable!("migrations apply: {error}"));
    db::vault_migrator()
        .run(&db)
        .await
        .unwrap_or_else(|error| unreachable!("vault migrations apply: {error}"));
    let db = PgPoolOptions::new()
        .max_connections(8)
        .after_connect(|conn, _| Box::pin(async move { conn.execute("SET ROLE app").await.map(|_| ()) }))
        .connect_with(db.connect_options().as_ref().clone())
        .await
        .unwrap_or_else(|error| unreachable!("app role pool connects: {error}"));
    let outbox = Outbox::default();
    let mut services = Services::default();
    services.insert(MailerService(Arc::new(outbox.clone())));
    let env = env(overrides);
    let config = Config::from_env(&env).unwrap_or_else(|error| unreachable!("test config is valid: {error}"));
    let state = assemble(config, &env, db.clone(), db, &modules, services)
        .unwrap_or_else(|error| unreachable!("test app assembles: {error}"));
    let router = http::router(state.clone(), &modules);
    TestApp { state, router, outbox }
}

impl TestApp {
    pub async fn run_jobs(&self) -> usize {
        run_due_jobs(&self.state).await.unwrap_or_else(|error| unreachable!("jobs run: {error}"))
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> TestResponse {
        self.send(method, path, body, cookie.map(|session| format!("__Host-session={session}")), &[]).await
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<String>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut builder = Request::builder().method(method).uri(path);
        if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("cf-connecting-ip")) {
            builder = builder.header("cf-connecting-ip", "203.0.113.7");
        }
        if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("sec-fetch-site")) {
            builder = builder.header("sec-fetch-site", "same-origin");
        }
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        self.dispatch(builder, body).await
    }

    pub async fn native(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
    ) -> TestResponse {
        self.native_with(method, path, body, bearer, &[]).await
    }

    pub async fn native_with(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        bearer: Option<&str>,
        headers: &[(&str, &str)],
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("cf-connecting-ip", "203.0.113.7")
            .header("x-session-transport", "bearer");
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        self.dispatch(builder, body).await
    }

    async fn dispatch(&self, mut builder: axum::http::request::Builder, body: Option<Value>) -> TestResponse {
        let body = match body {
            Some(json) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let request = builder.body(body).unwrap_or_else(|error| unreachable!("request builds: {error}"));
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|error| unreachable!("infallible: {error}"));
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap_or_else(|error| unreachable!("body reads: {error}"));
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        TestResponse { status, headers, body }
    }
}

pub fn unwrap<T>(result: Result<T, AppError>) -> T {
    result.unwrap_or_else(|error| unreachable!("unexpected error: {error}"))
}
