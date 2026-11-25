use std::net::IpAddr;

use sqlx::PgConnection;
use uuid::Uuid;

use crate::{AppError, http::ip_prefix};

#[derive(Debug, Clone, Default)]
pub struct Entry<'a> {
    pub action: &'a str,
    pub actor: Option<Uuid>,
    pub org: Option<Uuid>,
    pub target: Option<String>,
    pub ip: Option<IpAddr>,
}

pub async fn record(conn: &mut PgConnection, entry: Entry<'_>) -> Result<(), AppError> {
    sqlx::query!(
        "INSERT INTO kernel.audit_log (action, actor_id, org_id, target, ip_prefix) VALUES ($1, $2, $3, $4, $5)",
        entry.action,
        entry.actor,
        entry.org,
        entry.target,
        entry.ip.map(ip_prefix)
    )
    .execute(conn)
    .await?;
    metrics::counter!("audit_events_total", "action" => entry.action.to_owned()).increment(1);
    Ok(())
}
