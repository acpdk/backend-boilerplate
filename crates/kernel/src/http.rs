use std::{
    any::Any,
    convert::Infallible,
    future::{Future, ready},
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use axum::{
    BoxError, Router,
    error_handling::HandleErrorLayer,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, MatchedPath, Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use std::sync::Arc;

use tower::{
    ServiceBuilder, limit::GlobalConcurrencyLimitLayer, load_shed::error::Overloaded, timeout::error::Elapsed,
};
use tower_http::{
    catch_panic::CatchPanicLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};
use utoipa::{
    Modify, OpenApi as OpenApiDoc,
    openapi::{
        OpenApi,
        security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme},
    },
};
use utoipa_axum::router::OpenApiRouter;

use crate::{AppError, AppState, Module};

#[derive(Debug, Clone, Copy, Default, FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct Json<T>(pub T);

impl<T: serde::Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

#[derive(Debug, Clone, Copy, Default, FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct Query<T>(pub T);

#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip().to_canonical());
        let forwarded =
            || parts.headers.get("cf-connecting-ip").and_then(|value| value.to_str().ok()?.parse().ok());
        let client = match peer {
            Some(peer) if !state.config.trusted_proxies.iter().any(|network| network.contains(peer)) => {
                Some(peer)
            }
            _ => forwarded().or(peer),
        };
        ready(client.map(Self).ok_or_else(|| AppError::internal("client address unavailable")))
    }
}

impl ClientIp {
    #[must_use]
    pub fn bucket(self) -> String {
        match self.0 {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gpc(pub bool);

impl<S: Send + Sync> FromRequestParts<S> for Gpc {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        ready(Ok(Self(parts.headers.get("sec-gpc").is_some_and(|value| value == "1"))))
    }
}

#[must_use]
pub fn ip_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}::/48")
        }
    }
}

struct Security;

impl Modify for Security {
    fn modify(&self, openapi: &mut OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("__Host-session"))),
        );
        components.add_security_scheme("api_key", SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)));
    }
}

#[derive(OpenApiDoc)]
#[openapi(
    info(title = "Backend API", version = "1"),
    components(schemas(crate::error::Problem)),
    security(("session" = []), ("api_key" = [])),
    modifiers(&Security)
)]
struct ApiDoc;

fn api(modules: &[Box<dyn Module>]) -> (Router<AppState>, OpenApi) {
    let routes = modules.iter().fold(OpenApiRouter::new(), |router, module| router.merge(module.routes()));
    OpenApiRouter::with_openapi(ApiDoc::openapi()).nest("/api/v1", routes).split_for_parts()
}

#[must_use]
pub fn openapi(modules: &[Box<dyn Module>]) -> OpenApi {
    api(modules).1
}

pub fn router(state: AppState, modules: &[Box<dyn Module>]) -> Router {
    let (api, document) = api(modules);
    let document = Arc::new(document);
    let config = &state.config;
    let middleware = ServiceBuilder::new()
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(TraceLayer::new_for_http())
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(middleware::from_fn(record_metrics))
        .layer(HandleErrorLayer::new(overload_response))
        .load_shed()
        .layer(GlobalConcurrencyLimitLayer::new(config.concurrency_limit))
        .timeout(config.request_timeout)
        .layer(DefaultBodyLimit::max(config.body_limit))
        .layer(header_layer(header::CACHE_CONTROL, "no-store"))
        .layer(header_layer(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(header::REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(header::CONTENT_SECURITY_POLICY, "default-src 'none'; frame-ancestors 'none'"))
        .layer(header_layer(X_ROBOTS_TAG, "noindex, nofollow, noarchive"))
        .layer(middleware::from_fn_with_state(state.clone(), csrf_guard));
    Router::new()
        .route("/livez", get(|| async { StatusCode::NO_CONTENT }))
        .route("/readyz", get(readyz))
        .route("/api/v1/openapi.json", get(move || async move { axum::Json(Arc::clone(&document)) }))
        .merge(api)
        .fallback(|| async { AppError::NotFound })
        .layer(middleware)
        .with_state(state)
}

/// No API response (JSON, `openapi.json`, problems, admin) belongs in a search index.
const X_ROBOTS_TAG: HeaderName = HeaderName::from_static("x-robots-tag");

fn header_layer(name: HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value))
}

async fn readyz(State(state): State<AppState>) -> Result<StatusCode, AppError> {
    let database = async { sqlx::query!("SELECT 1 AS ready").fetch_one(&state.db).await.map(|_| ()) };
    let vault = async {
        match state.vault() {
            Ok(vault) => vault.ping().await,
            Err(_) => Ok(()),
        }
    };
    let (database, vault) = tokio::join!(database, vault);
    if database.is_err() || vault.is_err() {
        return Err(AppError::Unavailable { retry_after_secs: 1 });
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Clone, Default)]
pub struct CookielessPaths(pub Vec<String>);

async fn csrf_guard(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let cookieless = state
        .services
        .get::<CookielessPaths>()
        .is_some_and(|paths| paths.0.iter().any(|path| path == request.uri().path()));
    if cookieless {
        request.headers_mut().remove(header::COOKIE);
    }
    if is_cross_site_with_cookies(&request, &state.config.public_origin) {
        return AppError::Forbidden.into_response();
    }
    next.run(request).await
}

fn is_cross_site_with_cookies(request: &Request, public_origin: &str) -> bool {
    let headers = request.headers();
    if request.method().is_safe() || !headers.contains_key(header::COOKIE) {
        return false;
    }
    match headers.get("sec-fetch-site") {
        Some(site) => site != "same-origin" && site != "none",
        None => headers.get(header::ORIGIN).is_none_or(|origin| origin != public_origin),
    }
}

async fn record_metrics(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = match *request.method() {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "other",
    };
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |path| path.as_str().to_owned());
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "route" => route,
        "status" => status
    )
    .record(started.elapsed().as_secs_f64());
    response
}

async fn overload_response(error: BoxError) -> AppError {
    if error.is::<Overloaded>() || error.is::<Elapsed>() {
        AppError::Unavailable { retry_after_secs: 1 }
    } else {
        AppError::internal(error)
    }
}

fn panic_response(_: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!("handler panicked");
    AppError::internal("handler panicked").into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    const ORIGIN: &str = "https://app.example.com";

    fn request(method: &str, headers: &[(&str, &str)]) -> Request {
        let mut builder = Request::builder().method(method).uri("/");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).unwrap()
    }

    proptest::proptest! {
        #[test]
        fn cross_site_check_never_panics(site in ".{0,40}", origin in ".{0,80}", cookie in ".{0,80}") {
            let headers: Vec<(&str, &str)> = [("sec-fetch-site", site.as_str()), ("origin", origin.as_str()), ("cookie", cookie.as_str())]
                .into_iter()
                .filter(|(_, value)| axum::http::HeaderValue::from_str(value).is_ok())
                .collect();
            let _ = is_cross_site_with_cookies(&request("POST", &headers), ORIGIN);
        }

        #[test]
        fn ip_prefixes_hide_the_host_part(octets in proptest::array::uniform4(0u8..), segments in proptest::array::uniform8(0u16..)) {
            let v4 = ip_prefix(IpAddr::from(octets));
            proptest::prop_assert!(v4.ends_with(".0/24"));
            let v6 = ip_prefix(IpAddr::from(segments));
            proptest::prop_assert!(v6.ends_with("::/48"));
            proptest::prop_assert!(ClientIp(IpAddr::from(segments)).bucket().ends_with("::/64"));
        }
    }

    #[tokio::test]
    async fn trusts_forwarded_addresses_only_from_proxies() {
        let state =
            crate::testing::state(sqlx::PgPool::connect_lazy("postgres://localhost/none").unwrap(), []);
        let client = |peer: Option<&str>| {
            let mut request = request("GET", &[("cf-connecting-ip", "198.51.100.4")]);
            if let Some(peer) = peer {
                request.extensions_mut().insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4000)));
            }
            let (mut parts, ()) = request.map(|_| ()).into_parts();
            let state = state.clone();
            async move { ClientIp::from_request_parts(&mut parts, &state).await.unwrap().0.to_string() }
        };
        assert_eq!(client(Some("127.0.0.1")).await, "198.51.100.4");
        assert_eq!(client(Some("203.0.113.8")).await, "203.0.113.8");
        assert_eq!(client(None).await, "198.51.100.4");
    }

    #[test]
    fn allows_safe_methods() {
        assert!(!is_cross_site_with_cookies(&request("GET", &[("cookie", "a=b")]), ORIGIN));
    }

    #[test]
    fn allows_requests_without_cookies() {
        assert!(!is_cross_site_with_cookies(&request("POST", &[("sec-fetch-site", "cross-site")]), ORIGIN));
    }

    #[test]
    fn blocks_cross_site_cookie_requests() {
        let request = request("POST", &[("cookie", "a=b"), ("sec-fetch-site", "cross-site")]);
        assert!(is_cross_site_with_cookies(&request, ORIGIN));
    }

    #[test]
    fn allows_same_origin_cookie_requests() {
        let request = request("POST", &[("cookie", "a=b"), ("sec-fetch-site", "same-origin")]);
        assert!(!is_cross_site_with_cookies(&request, ORIGIN));
    }

    #[test]
    fn falls_back_to_origin_header() {
        let same = request("DELETE", &[("cookie", "a=b"), ("origin", ORIGIN)]);
        let other = request("DELETE", &[("cookie", "a=b"), ("origin", "https://evil.example")]);
        let missing = request("DELETE", &[("cookie", "a=b")]);
        assert!(!is_cross_site_with_cookies(&same, ORIGIN));
        assert!(is_cross_site_with_cookies(&other, ORIGIN));
        assert!(is_cross_site_with_cookies(&missing, ORIGIN));
    }
}
