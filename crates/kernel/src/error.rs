use axum::{
    extract::rejection::JsonRejection,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::ConfigError;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("second factor required")]
    MfaRequired,
    #[error("forbidden")]
    Forbidden,
    #[error("recent authentication required")]
    StepUpRequired,
    #[error("challenge required")]
    ChallengeRequired,
    #[error("device-bound passkey required")]
    DeviceBoundRequired,
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("upgrade required: {0}")]
    UpgradeRequired(String),
    #[error("payload too large")]
    PayloadTooLarge,
    #[error("too many requests")]
    RateLimited { retry_after_secs: u64 },
    #[error("service unavailable")]
    Unavailable { retry_after_secs: u64 },
    #[error(transparent)]
    Internal(BoxError),
}

impl AppError {
    pub fn internal(error: impl Into<BoxError>) -> Self {
        Self::Internal(error.into())
    }

    fn problem(&self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid-request", "Invalid request"),
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated", "Authentication required"),
            Self::MfaRequired => (StatusCode::UNAUTHORIZED, "mfa-required", "Second factor required"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "forbidden", "Forbidden"),
            Self::DeviceBoundRequired => {
                (StatusCode::FORBIDDEN, "device-bound-required", "Device-bound passkey required")
            }
            Self::ChallengeRequired => (StatusCode::FORBIDDEN, "challenge-required", "Challenge required"),
            Self::StepUpRequired => {
                (StatusCode::FORBIDDEN, "step-up-required", "Recent authentication required")
            }
            Self::NotFound => (StatusCode::NOT_FOUND, "not-found", "Not found"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict", "Conflict"),
            Self::UpgradeRequired(_) => {
                (StatusCode::PAYMENT_REQUIRED, "upgrade-required", "Upgrade required")
            }
            Self::PayloadTooLarge => {
                (StatusCode::PAYLOAD_TOO_LARGE, "payload-too-large", "Payload too large")
            }
            Self::RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, "rate-limited", "Too many requests"),
            Self::Unavailable { .. } => {
                (StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Service unavailable")
            }
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal", "Internal error"),
        }
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    kind: String,
    title: &'static str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, title) = self.problem();
        let detail = match &self {
            Self::Invalid(detail) | Self::Conflict(detail) | Self::UpgradeRequired(detail) => {
                Some(detail.clone())
            }
            Self::Internal(error) => {
                tracing::error!(error = %error, "internal error");
                None
            }
            _ => None,
        };
        let retry_after = match self {
            Self::RateLimited { retry_after_secs } | Self::Unavailable { retry_after_secs } => {
                Some(retry_after_secs)
            }
            _ => None,
        };
        let problem = Problem { kind: format!("/problems/{code}"), title, status: status.as_u16(), detail };
        let mut response = (status, axum::Json(problem)).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
        if let Some(seconds) = retry_after {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

impl From<JsonRejection> for AppError {
    fn from(rejection: JsonRejection) -> Self {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Self::PayloadTooLarge
        } else {
            Self::Invalid(rejection.body_text())
        }
    }
}

impl From<axum::extract::rejection::QueryRejection> for AppError {
    fn from(rejection: axum::extract::rejection::QueryRejection) -> Self {
        Self::Invalid(rejection.body_text())
    }
}

impl From<sqlx::Error> for AppError {
    fn from(error: sqlx::Error) -> Self {
        Self::internal(error)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        Self::internal(error)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Metrics(#[from] metrics_exporter_prometheus::BuildError),
    #[error("duplicate job name {0}")]
    DuplicateJob(&'static str),
    #[error("duplicate permission {0}")]
    DuplicatePermission(&'static str),
    #[error("{0} permissions declared, the maximum is 128")]
    TooManyPermissions(usize),
    #[error("missing service: {0}")]
    MissingService(&'static str),
    #[error("http client: {0}")]
    HttpClient(#[from] reqwest::Error),
    #[error("duplicate migration version {0}")]
    DuplicateMigration(i64),
    #[error("{0}")]
    Stopped(String),
    #[error("unknown command {0}")]
    UnknownCommand(String),
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    async fn body(error: AppError) -> (StatusCode, Option<String>, serde_json::Value) {
        let response = error.into_response();
        let status = response.status();
        let retry =
            response.headers().get(header::RETRY_AFTER).map(|value| value.to_str().unwrap().to_owned());
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/problem+json");
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, retry, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn renders_problem_details() {
        let (status, _, json) = body(AppError::Invalid("email".into())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["type"], "/problems/invalid-request");
        assert_eq!(json["detail"], "email");
    }

    #[tokio::test]
    async fn hides_internal_details() {
        let (status, _, json) = body(AppError::internal("db password leaked")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(json.get("detail").is_none());
    }

    #[tokio::test]
    async fn sets_retry_after() {
        let (status, retry, _) = body(AppError::RateLimited { retry_after_secs: 7 }).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(retry.as_deref(), Some("7"));
    }
}
