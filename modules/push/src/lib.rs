mod apns;
mod devices;
mod fcm;

use std::sync::Arc;

use kernel::{
    AppError, AppState, Env, Event, JobSpec, Module, Notification, Services, StartupError, Trigger, db,
    privacy::PersonalData,
};
use serde::{Deserialize, Serialize};
use sqlx::migrate::Migrator;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

const SEND_JOB: &str = "push.send";
pub(crate) const TOKEN: &str = "push.token";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Message {
    pub kind: String,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Sent,
    Gone,
    Retry,
    Rejected,
}

#[derive(Debug)]
pub(crate) struct Service {
    apns: Option<apns::Apns>,
    fcm: Option<fcm::Fcm>,
}

impl Service {
    pub(crate) fn supports(&self, platform: &str) -> bool {
        match platform {
            devices::APNS => self.apns.is_some(),
            devices::FCM => self.fcm.is_some(),
            _ => false,
        }
    }
}

pub(crate) fn service(state: &AppState) -> Result<&Arc<Service>, AppError> {
    state.service::<Arc<Service>>()
}

#[derive(Debug)]
pub struct Push;

impl Module for Push {
    fn name(&self) -> &'static str {
        "push"
    }

    fn init(&self, env: &Env, services: &mut Services) -> Result<(), StartupError> {
        services
            .insert(Arc::new(Service { apns: apns::Apns::from_env(env)?, fcm: fcm::Fcm::from_env(env)? }));
        Ok(())
    }

    fn migrations(&self) -> &'static Migrator {
        &MIGRATIONS
    }

    fn routes(&self) -> OpenApiRouter<AppState> {
        OpenApiRouter::new().routes(routes!(devices::register, devices::unregister))
    }

    fn jobs(&self) -> Vec<JobSpec> {
        vec![
            JobSpec::new("push.fan_out", Trigger::Event(Notification::NAME), fan_out),
            JobSpec::new(SEND_JOB, Trigger::Manual, send),
        ]
    }

    fn personal_data(&self) -> Option<Arc<dyn PersonalData>> {
        Some(Arc::new(devices::DeviceData))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Delivery {
    device_id: Uuid,
    user_id: Uuid,
    message: Message,
}

async fn fan_out(state: AppState, notification: Notification) -> Result<(), AppError> {
    let mut tx = db::user_tx(&state.db, notification.user_id).await?;
    let devices = sqlx::query_scalar!("SELECT id FROM push.devices WHERE user_id = $1", notification.user_id)
        .fetch_all(&mut *tx)
        .await?;
    let message = Message { kind: notification.kind, id: notification.id };
    for device_id in devices {
        let delivery = Delivery { device_id, user_id: notification.user_id, message: message.clone() };
        state.jobs.enqueue(&mut tx, SEND_JOB, &delivery).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn send(state: AppState, delivery: Delivery) -> Result<(), AppError> {
    let service = service(&state)?;
    let mut tx = db::user_tx(&state.db, delivery.user_id).await?;
    let device = sqlx::query!(
        "SELECT platform, sandbox, token FROM push.devices WHERE id = $1 AND user_id = $2",
        delivery.device_id,
        delivery.user_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(device) = device else {
        return Ok(());
    };
    let Some(token) = state.vault()?.decrypt(delivery.user_id, TOKEN, &device.token).await? else {
        return Ok(());
    };
    let outcome = match (device.platform.as_str(), &service.apns, &service.fcm) {
        (devices::APNS, Some(apns), _) => apns.send(&token, device.sandbox, &delivery.message).await?,
        (devices::FCM, _, Some(fcm)) => fcm.send(&token, &delivery.message).await?,
        _ => Outcome::Rejected,
    };
    match outcome {
        Outcome::Sent => Ok(()),
        Outcome::Retry => Err(AppError::internal("push provider unavailable")),
        Outcome::Rejected => {
            tracing::warn!(device = %delivery.device_id, "push provider rejected the notification");
            Ok(())
        }
        Outcome::Gone => {
            let mut tx = db::user_tx(&state.db, delivery.user_id).await?;
            sqlx::query!("DELETE FROM push.devices WHERE id = $1", delivery.device_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok(())
        }
    }
}
