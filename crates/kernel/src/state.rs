use std::sync::Arc;

use sqlx::PgPool;

use crate::{Config, Jobs, Services};

#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub jobs: Jobs,
    pub services: Arc<Services>,
}
