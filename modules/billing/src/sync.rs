use axum::http::Method;
use kernel::{
    AppError, AppState, Event,
    audit::{self, Entry},
    db, token,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tenancy::OrgDeleted;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    checkout_token,
    paddle::{Envelope, Paddle, Subscription},
    service,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionChanged {
    pub org_id: Uuid,
}

impl Event for SubscriptionChanged {
    const NAME: &'static str = "billing.subscription_changed";
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredEvent {
    pub event_id: String,
}

pub(crate) async fn apply(
    state: &AppState,
    subscription: &Subscription,
    observed_at: OffsetDateTime,
) -> Result<bool, AppError> {
    let Some(org_id) = subscription.org_id() else {
        tracing::warn!(subscription = %subscription.id, "subscription without org_id custom data ignored");
        return Ok(false);
    };
    let expected = token::hash_token(&checkout_token(state, org_id)?);
    if subscription.checkout_token().map(token::hash_token) != Some(expected) {
        tracing::warn!(subscription = %subscription.id, "subscription with an invalid checkout token ignored");
        return Ok(false);
    }
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let exists =
        sqlx::query_scalar!("SELECT id FROM tenancy.organizations WHERE id = $1 FOR KEY SHARE", org_id)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
    if !exists {
        tx.commit().await?;
        tracing::warn!(subscription = %subscription.id, "subscription for a deleted organization, canceling");
        if subscription.status != "canceled"
            && let Some(paddle) = &service(state)?.paddle
        {
            cancel(paddle, &subscription.id).await?;
        }
        return Ok(false);
    }
    let applied = sqlx::query!(
        "INSERT INTO billing.subscriptions
           (id, org_id, status, price_ids, current_period_end, scheduled_change, scheduled_change_at, source_updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (id) DO UPDATE SET
           status = excluded.status, price_ids = excluded.price_ids, current_period_end = excluded.current_period_end,
           scheduled_change = excluded.scheduled_change, scheduled_change_at = excluded.scheduled_change_at,
           source_updated_at = excluded.source_updated_at, synced_at = now()
         WHERE billing.subscriptions.source_updated_at < excluded.source_updated_at
           AND billing.subscriptions.org_id = excluded.org_id",
        subscription.id,
        org_id,
        subscription.status,
        &subscription.price_ids(),
        subscription.current_billing_period.as_ref().map(|period| period.ends_at),
        subscription.scheduled_change.as_ref().map(|change| change.action.clone()),
        subscription.scheduled_change.as_ref().map(|change| change.effective_at),
        observed_at.max(subscription.updated_at)
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if applied && subscription.status != "canceled" {
        sqlx::query!(
            "INSERT INTO billing.customers (org_id, paddle_customer_id) VALUES ($1, $2)
             ON CONFLICT (org_id) DO NOTHING",
            org_id,
            subscription.customer_id
        )
        .execute(&mut *tx)
        .await?;
    }
    if applied {
        state.jobs.publish(&mut tx, &SubscriptionChanged { org_id }).await?;
        let entry = Entry {
            action: "billing.subscription_changed",
            org: Some(org_id),
            target: Some(format!("{} {}", subscription.id, subscription.status)),
            ..Entry::default()
        };
        audit::record(&mut tx, entry).await?;
    }
    tx.commit().await?;
    service(state)?.forget(org_id);
    Ok(applied)
}

pub(crate) async fn apply_event(state: AppState, input: StoredEvent) -> Result<(), AppError> {
    let payload = sqlx::query_scalar!(
        "SELECT payload FROM billing.webhook_events WHERE id = $1 AND processed_at IS NULL",
        input.event_id
    )
    .fetch_optional(&state.db)
    .await?;
    let Some(payload) = payload else {
        return Ok(());
    };
    let envelope: Envelope = serde_json::from_value(payload)?;
    let subscription: Subscription = serde_json::from_value(envelope.data.clone())?;
    apply(&state, &subscription, envelope.occurred_at()?).await?;
    sqlx::query!("UPDATE billing.webhook_events SET processed_at = now() WHERE id = $1", input.event_id)
        .execute(&state.db)
        .await?;
    Ok(())
}

pub(crate) async fn reconcile(state: AppState, (): ()) -> Result<(), AppError> {
    let Some(paddle) = service(&state)?.paddle.as_ref() else {
        return Ok(());
    };
    let mut next = Some("/subscriptions?per_page=200".to_owned());
    let mut failed = 0_u32;
    while let Some(url) = next.take() {
        let page = paddle.call(Method::GET, &url, None).await?;
        let subscriptions: Vec<Subscription> = serde_json::from_value(page["data"].clone())?;
        for subscription in &subscriptions {
            if let Err(error) = apply(&state, subscription, subscription.updated_at).await {
                tracing::error!(%error, subscription = %subscription.id, "subscription reconcile failed");
                failed += 1;
            }
        }
        if page["meta"]["pagination"]["has_more"].as_bool() == Some(true) {
            next = page["meta"]["pagination"]["next"].as_str().map(str::to_owned);
        }
    }
    if failed > 0 {
        return Err(AppError::internal(format!("{failed} subscriptions failed to reconcile")));
    }
    Ok(())
}

async fn cancel(paddle: &Paddle, id: &str) -> Result<(), AppError> {
    let body = json!({ "effective_from": "immediately" });
    if let Err(error) = paddle.call(Method::POST, &format!("/subscriptions/{id}/cancel"), Some(&body)).await {
        let current = paddle.call(Method::GET, &format!("/subscriptions/{id}"), None).await?;
        if current["data"]["status"] != "canceled" {
            return Err(error);
        }
    }
    Ok(())
}

pub(crate) async fn org_deleted(state: AppState, event: OrgDeleted) -> Result<(), AppError> {
    let service = service(&state)?;
    let mut tx = db::tenant_tx(&state.db, event.org_id).await?;
    let active = sqlx::query_scalar!(
        "SELECT id FROM billing.subscriptions WHERE org_id = $1 AND status <> 'canceled'",
        event.org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    if let Some(paddle) = &service.paddle {
        for id in &active {
            cancel(paddle, id).await?;
        }
    }
    let mut tx = db::tenant_tx(&state.db, event.org_id).await?;
    sqlx::query!("DELETE FROM billing.subscriptions WHERE org_id = $1", event.org_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query!("DELETE FROM billing.customers WHERE org_id = $1", event.org_id).execute(&mut *tx).await?;
    tx.commit().await?;
    service.forget(event.org_id);
    Ok(())
}
