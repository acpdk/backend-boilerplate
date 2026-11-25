use kernel::{
    AppError, AppState, db,
    privacy::{DataFuture, Declaration, PersonalData, Subject},
};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Debug)]
pub(crate) struct BillingData;

async fn export_org(state: &AppState, org_id: Uuid) -> Result<Value, AppError> {
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let customer =
        sqlx::query_scalar!("SELECT paddle_customer_id FROM billing.customers WHERE org_id = $1", org_id)
            .fetch_optional(&mut *tx)
            .await?;
    let subscriptions = sqlx::query!(
        "SELECT id, status, price_ids, current_period_end FROM billing.subscriptions WHERE org_id = $1",
        org_id
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({
        "paddle_customer_id": customer,
        "subscriptions": subscriptions.iter().map(|s| json!({
            "id": s.id, "status": s.status, "price_ids": s.price_ids,
            "current_period_end": s.current_period_end.map(time::OffsetDateTime::unix_timestamp),
        })).collect::<Vec<_>>(),
    }))
}

impl PersonalData for BillingData {
    fn declaration(&self) -> Declaration {
        Declaration {
            module: "billing",
            categories: &["Paddle customer id", "subscription plan and status"],
            purpose: "Grant paid features; payment details and invoices stay with Paddle as Merchant of Record",
            legal_basis: "Contract (GDPR Art. 6(1)(b)); Paddle keeps invoices under its legal obligations",
            retention: "Until the organization is deleted; processed webhook events after 90 days",
            processors: &["Paddle (Merchant of Record)"],
        }
    }

    fn export<'a>(&'a self, state: &'a AppState, subject: Subject) -> DataFuture<'a, Value> {
        Box::pin(async move {
            match subject {
                Subject::Org(org_id) => export_org(state, org_id).await,
                Subject::User(_) => Ok(Value::Null),
            }
        })
    }

    fn erase<'a>(&'a self, _state: &'a AppState, _subject: Subject) -> DataFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}
