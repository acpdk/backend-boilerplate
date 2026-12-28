mod data;
mod paddle;
mod plans;
mod routes;
mod sync;

use std::{fs, sync::Arc, time::Duration};

use kernel::{
    AppError, AppState, Broadcast, ConfigError, Env, Event, Generation, JobSpec, Module, Outbound,
    Permission, Secret, Services, StartupError, Trigger, db,
};
use moka::sync::Cache;
use sqlx::migrate::Migrator;
use tenancy::OrgDeleted;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub use plans::{Catalog, Entitlements, Plan};
pub use sync::SubscriptionChanged;

/// Entry points for the targets in `fuzz/`, built only by `cargo fuzz`.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    pub fn webhook(header: &str, body: &[u8]) {
        let secret = kernel::Secret::new("secret".to_owned());
        crate::paddle::verify(&secret, header, body, 1_700_000_000);
    }
}

pub const BILLING_READ: Permission = Permission("billing.read");
pub const BILLING_MANAGE: Permission = Permission("billing.manage");

pub(crate) const APPLY_EVENT_JOB: &str = "billing.apply_event";

static PERMISSIONS: [Permission; 2] = [BILLING_READ, BILLING_MANAGE];
static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

#[derive(Debug)]
pub(crate) struct Service {
    catalog: Catalog,
    paddle: Option<paddle::Paddle>,
    webhook_secret: Option<Secret>,
    cache: Cache<Uuid, Entitlements>,
    broadcast: Broadcast,
    generation: Generation,
}

impl Service {
    fn from_env(env: &Env, broadcast: Broadcast) -> Result<Self, StartupError> {
        let plans = if let Some(inline) = env.optional::<String>("BILLING_PLANS")? {
            inline
        } else {
            let path: String = env.required("BILLING_PLANS_FILE")?;
            fs::read_to_string(path).map_err(|error| ConfigError::SecretFile("BILLING_PLANS_FILE", error))?
        };
        let catalog = Catalog::parse(&plans).map_err(|error| {
            tracing::error!(%error, "invalid plan catalog");
            ConfigError::Invalid("BILLING_PLANS_FILE")
        })?;
        let host = match env.or::<String>("PADDLE_ENVIRONMENT", "sandbox".into())?.as_str() {
            "sandbox" => paddle::SANDBOX_HOST,
            "production" => paddle::LIVE_HOST,
            _ => return Err(ConfigError::Invalid("PADDLE_ENVIRONMENT").into()),
        };
        let paddle = env
            .secret("PADDLE_API_KEY")?
            .map(|api_key| Outbound::new(&[host]).map(|outbound| paddle::Paddle { outbound, api_key, host }))
            .transpose()?;
        let webhook_secret = env.secret("PADDLE_WEBHOOK_SECRET")?;
        if env.production() && paddle.is_none() {
            return Err(ConfigError::Missing("PADDLE_API_KEY_FILE").into());
        }
        if env.production() && webhook_secret.is_none() {
            return Err(ConfigError::Missing("PADDLE_WEBHOOK_SECRET_FILE").into());
        }
        let seconds: u64 = env.or("BILLING_CACHE_SECS", 10)?;
        let cache = Cache::builder()
            .time_to_live(Duration::from_secs(seconds.max(1)))
            .max_capacity(if seconds == 0 { 0 } else { 100_000 })
            .build();
        Ok(Self { catalog, paddle, webhook_secret, cache, broadcast, generation: Generation::default() })
    }

    pub(crate) fn forget(&self, org_id: Uuid) {
        self.generation.bump();
        self.cache.invalidate(&org_id);
        self.broadcast.send("billing", &org_id.to_string());
    }

    fn evict(&self, key: Option<&str>) {
        self.generation.bump();
        match key.and_then(|key| key.parse::<Uuid>().ok()) {
            Some(org_id) => self.cache.invalidate(&org_id),
            None => self.cache.invalidate_all(),
        }
    }
}

pub(crate) fn service(state: &AppState) -> Result<&Arc<Service>, AppError> {
    state.service::<Arc<Service>>()
}

pub fn checkout_token(state: &AppState, org_id: Uuid) -> Result<String, AppError> {
    Ok(hex::encode(state.vault()?.blind_index(&format!("checkout:{org_id}"))))
}

pub async fn entitlements(state: &AppState, org_id: Uuid) -> Result<Entitlements, AppError> {
    let service = service(state)?;
    if let Some(cached) = service.cache.get(&org_id) {
        return Ok(cached);
    }
    let ticket = service.generation.ticket();
    let mut tx = db::tenant_tx(&state.db, org_id).await?;
    let rows = sqlx::query!("SELECT status, price_ids FROM billing.subscriptions WHERE org_id = $1", org_id)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let entitlements =
        service.catalog.entitlements(rows.iter().map(|row| (row.status.as_str(), row.price_ids.as_slice())));
    service.cache.insert(org_id, entitlements.clone());
    if service.generation.changed(ticket) {
        service.cache.invalidate(&org_id);
    }
    Ok(entitlements)
}

#[derive(Debug)]
pub struct Billing;

impl Module for Billing {
    fn name(&self) -> &'static str {
        "billing"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        let broadcast = services.get::<Broadcast>().cloned().unwrap_or_default();
        let service = Arc::new(Service::from_env(env, broadcast.clone())?);
        let local = Arc::clone(&service);
        broadcast.subscribe("billing", move |key| local.evict(key));
        services.insert(service);
        Ok(())
    }

    fn permissions(&self) -> &'static [Permission] {
        &PERMISSIONS
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new()
            .routes(routes!(routes::plans))
            .routes(routes!(routes::overview))
            .routes(routes!(routes::portal))
            .routes(routes!(routes::webhook))
    }

    fn personal_data(&self) -> Option<Arc<dyn kernel::privacy::PersonalData>> {
        Some(Arc::new(data::BillingData))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new(APPLY_EVENT_JOB, Trigger::Manual, sync::apply_event),
            JobSpec::new("billing.reconcile", Trigger::Every(Duration::from_hours(24)), sync::reconcile),
            JobSpec::new("billing.org_deleted", Trigger::Event(OrgDeleted::NAME), sync::org_deleted),
            JobSpec::new("billing.prune_webhook_events", Trigger::Every(Duration::from_hours(24)), prune),
        ]
    }
}

async fn prune(state: AppState, (): ()) -> Result<(), AppError> {
    sqlx::query!("DELETE FROM billing.webhook_events WHERE received_at < now() - interval '90 days'")
        .execute(&state.db)
        .await?;
    Ok(())
}
