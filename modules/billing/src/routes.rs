use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode},
};
use kernel::{AppError, AppState, http::Json};
use serde::Serialize;
use serde_json::{Value, json};
use tenancy::Member;
use time::OffsetDateTime;

use crate::{
    BILLING_MANAGE, BILLING_READ, checkout_token, entitlements,
    paddle::{Envelope, verify},
    plans::Entitlements,
    service,
    sync::StoredEvent,
};

#[utoipa::path(get, path = "/billing/plans", tag = "billing", responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn plans(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    let catalog = &service(&state)?.catalog;
    Ok(Json(json!({ "free": catalog.free, "plans": catalog.plans })))
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct SubscriptionView {
    id: String,
    status: String,
    price_ids: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    current_period_end: Option<OffsetDateTime>,
    scheduled_change: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    scheduled_change_at: Option<OffsetDateTime>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct Overview {
    entitlements: Entitlements,
    subscriptions: Vec<SubscriptionView>,
    checkout: Value,
}

#[utoipa::path(get, path = "/orgs/{org_id}/billing", tag = "billing", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = Overview), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn overview(
    State(state): State<AppState>,
    member: Member,
) -> Result<Json<Overview>, AppError> {
    member.require(BILLING_READ)?;
    let mut tx = member.tx(&state.db).await?;
    let subscriptions = sqlx::query_as!(
        SubscriptionView,
        "SELECT id, status, price_ids, current_period_end, scheduled_change, scheduled_change_at
         FROM billing.subscriptions WHERE org_id = $1 ORDER BY source_updated_at DESC",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    let customer = sqlx::query_scalar!(
        "SELECT paddle_customer_id FROM billing.customers WHERE org_id = $1",
        member.org_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let token =
        member.require(BILLING_MANAGE).is_ok().then(|| checkout_token(&state, member.org_id)).transpose()?;
    Ok(Json(Overview {
        entitlements: entitlements(&state, member.org_id).await?,
        subscriptions,
        checkout: json!({
            "custom_data": { "org_id": member.org_id, "checkout_token": token },
            "customer_id": customer,
        }),
    }))
}

#[utoipa::path(post, path = "/orgs/{org_id}/billing/portal", tag = "billing", params(("org_id" = uuid::Uuid, Path)), responses((status = 200, body = serde_json::Value), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn portal(State(state): State<AppState>, member: Member) -> Result<Json<Value>, AppError> {
    member.require(BILLING_MANAGE)?;
    member.user()?;
    let paddle = service(&state)?.paddle.as_ref().ok_or(AppError::Unavailable { retry_after_secs: 60 })?;
    let mut tx = member.tx(&state.db).await?;
    let customer = sqlx::query_scalar!(
        "SELECT paddle_customer_id FROM billing.customers WHERE org_id = $1",
        member.org_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let subscription_ids = sqlx::query_scalar!(
        "SELECT id FROM billing.subscriptions WHERE org_id = $1 AND status <> 'canceled'",
        member.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let body = json!({ "subscription_ids": subscription_ids });
    let session =
        paddle.call(Method::POST, &format!("/customers/{customer}/portal-sessions"), Some(&body)).await?;
    Ok(Json(json!({
        "url": session["data"]["urls"]["general"]["overview"],
        "subscriptions": session["data"]["urls"]["subscriptions"],
    })))
}

#[utoipa::path(post, path = "/webhooks/paddle", tag = "billing", responses((status = "2XX", description = "Success"), (status = "4XX", body = kernel::Problem)))]
pub(crate) async fn webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    let secret = service(&state)?.webhook_secret.as_ref().ok_or(AppError::NotFound)?;
    let signature = headers.get("paddle-signature").and_then(|value| value.to_str().ok()).unwrap_or_default();
    if !verify(secret, signature, &body, OffsetDateTime::now_utc().unix_timestamp()) {
        return Err(AppError::Unauthenticated);
    }
    let envelope: Envelope =
        serde_json::from_slice(&body).map_err(|error| AppError::Invalid(error.to_string()))?;
    let payload: Value = serde_json::from_slice(&body)?;
    let mut tx = state.db.begin().await?;
    let fresh = sqlx::query!(
        "INSERT INTO billing.webhook_events (id, event_type, payload) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        envelope.event_id,
        envelope.event_type,
        payload
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if fresh && envelope.event_type.starts_with("subscription.") {
        state
            .jobs
            .enqueue(&mut tx, crate::APPLY_EVENT_JOB, &StoredEvent { event_id: envelope.event_id })
            .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::OK)
}
